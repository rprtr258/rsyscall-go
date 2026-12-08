// Package ram ports rsyscall.org's memory.ram and memory.allocator: the
// RAM facade for typed allocations and the split/merge/refcounted
// allocator underneath them, freed ranges reused instead of the
// grow-only arena the core Malloc offers.
//
// The pieces map to the original one-to-one:
//
//	Allocator  — carves Allocations out of mmap'd backing mappings, first
//	             fit with splitting; freed ranges are recycled and a fully
//	             free mapping is unmapped (the original UnlimitedAllocator)
//	Allocation — one range: Split/Merge/Free, also freed on GC
//	RAM        — the malloc/ptr sugar: serialize a value, allocate, write
//	Pointer[T] — typed memory region with Write/Read/Reinterpret
//	PerformBatch — batch many allocations+writes into one big allocation
//	               and one memory write, two-run tagless-final style
//
// Memory lives in the thread's context like every other resource: the
// local thread's mappings are directly addressable slices, a remote
// thread's go through its memory transport (the chunked mem ops, or the
// ssh data-channel transport). Writing to a pointer of a thread that
// exec'd a program fails with rsyscall.ErrStalePointer: the mappings died
// with the exec'd program.
package ram

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"

	"integration/rsyscall"
	"integration/rsyscall/mmach"
)

// leakLog receives the full-handle-GC leak warnings: stderr, like the
// original's logger.warning on __del__ of a live handle.
var leakLog io.Writer = os.Stderr

// sortByOff sorts free intervals by offset.
func sortByOff(list []interval) {
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j].off < list[j-1].off; j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
}

// chunkSize is the size of one mmap'd backing mapping. Freed ranges are
// recycled inside mappings; a mapping goes away only when fully free.
const chunkSize = 128 * 1024

// alignUp rounds n up to a multiple of 8, so values written into
// allocations work as aligned syscall arguments. Offsets and occupied
// ranges in the free lists are always 8-aligned; a requested size is
// rounded up for bookkeeping and the gap is returned on Free.
func alignUp(n int) int { return (n + 7) &^ 7 }

var (
	errInvalidSize   = errors.New("ram: invalid allocation size")
	errUseAfterFree  = errors.New("ram: allocation used after free")
	errNotAdjacent   = errors.New("ram: allocations are not adjacent")
	errStale         = errors.New("ram: allocator's thread replaced its program")
	errBatchMismatch = errors.New("ram: batch allocated differently on the second run")
)

// interval is one free range inside a mapping: [off, off+size). Both are
// 8-aligned.
type interval struct {
	off  int
	size int
}

// mapping is one mmap'd backing region with its free list.
type mapping struct {
	m    *mmach.MemoryMapping
	free []interval // sorted by off, coalesced after every change
}

// Allocator carves Allocations out of mappings in one thread's context:
// first fit over the free lists, new mappings as needed, freed ranges
// recycled, fully free mappings unmapped. Safe for concurrent use.
type Allocator struct {
	t    *rsyscall.Thread
	gen  uint64 // thread generation at creation; a bump invalidates everything
	mu   sync.Mutex
	pool []*mapping
}

// NewAllocator creates an allocator that maps memory in t's context.
func NewAllocator(t *rsyscall.Thread) *Allocator {
	return &Allocator{t: t, gen: t.Gen()}
}

// checkThread fails every use after the thread replaced its program: all
// its mappings died with the exec.
func (a *Allocator) checkThread() error {
	if a.t.Gen() != a.gen {
		return errStale
	}
	return nil
}

// Malloc carves size bytes out of a mapping, splitting a free range or
// mapping a fresh one when nothing fits.
func (a *Allocator) Malloc(size int) (*Allocation, error) {
	if size < 0 {
		return nil, errInvalidSize
	}
	out, err := a.BulkMalloc([]int{size})
	if err != nil {
		return nil, err
	}
	return out[0], nil
}

// BulkMalloc carves one allocation per size out of a single block, so a
// batch of allocations costs one mapping at most: the block is split into
// the pieces in order.
func (a *Allocator) BulkMalloc(sizes []int) ([]*Allocation, error) {
	total := 0
	for _, s := range sizes {
		if s < 0 {
			return nil, errInvalidSize
		}
		total += alignUp(s)
	}
	if total == 0 {
		total = 8
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.checkThread(); err != nil {
		return nil, err
	}
	for {
		var iv interval
		var m *mapping
		var found bool
		for _, pm := range a.pool {
			if iv, found = firstFit(pm.free, total); found {
				m = pm
				break
			}
		}
		if !found {
			if err := a.mapChunkLocked(); err != nil {
				return nil, err
			}
			continue
		}
		m.free = carve(m.free, iv, total)
		out := make([]*Allocation, len(sizes))
		off := iv.off
		for i, s := range sizes {
			out[i] = &Allocation{a: a, m: m, off: off, size: s, used: alignUp(s)}
			out[i].setFinalizer()
			off += alignUp(s)
		}
		return out, nil
	}
}

// mapChunkLocked maps one fresh backing mapping, entirely free.
func (a *Allocator) mapChunkLocked() error {
	m, err := mmach.Mmap(a.t, nil, chunkSize, mmach.PROT_READ|mmach.PROT_WRITE, mmach.MAP_PRIVATE|mmach.MAP_ANONYMOUS, nil, 0)
	if err != nil {
		return fmt.Errorf("ram: mapping %d bytes in the thread's context: %w", chunkSize, err)
	}
	a.pool = append(a.pool, &mapping{m: m, free: []interval{{off: 0, size: chunkSize}}})
	return nil
}

// Allocation is one range of bytes in a mapping: what Malloc hands out.
// Split breaks it into two adjacent allocations, Merge re-joins them, Free
// returns the range for reuse. An allocation dropped without Free is freed
// by the garbage collector (full handle GC, like the original's __del__).
type Allocation struct {
	a      *Allocator
	m      *mapping
	off    int  // byte offset in the mapping; 8-aligned
	size   int  // requested size
	used   int  // occupied bytes, alignUp(size): covers the alignment gap
	frozen bool // batch-internal view of a block: Free is withheld
	freed  bool
}

// Offset returns the allocation's byte offset in its mapping.
func (al *Allocation) Offset() int { return al.off }

// Size returns the allocation's requested size in bytes.
func (al *Allocation) Size() int { return al.size }

// Free returns the allocation's range for reuse; a mapping that is fully
// free again is unmapped. Freeing twice is a no-op.
func (al *Allocation) Free() {
	if al == nil || al.frozen || al.freed {
		return
	}
	a, m, free := al.a, al.m, interval{off: al.off, size: al.used}
	al.freed = true
	a.mu.Lock()
	defer a.mu.Unlock()
	m.free = insert(m.free, free)
	if len(m.free) == 1 && m.free[0].off == 0 && m.free[0].size == chunkSize {
		m.m.Munmap()
		for i, pm := range a.pool {
			if pm == m {
				a.pool = append(a.pool[:i], a.pool[i+1:]...)
				break
			}
		}
	}
}

// Split invalidates al and returns two adjacent allocations: the first
// size bytes, the remainder.
func (al *Allocation) Split(size int) (*Allocation, *Allocation, error) {
	if al.freed {
		return nil, nil, errUseAfterFree
	}
	if size <= 0 || size >= al.size {
		return nil, nil, errInvalidSize
	}
	left := &Allocation{a: al.a, m: al.m, off: al.off, size: size, used: alignUp(size)}
	right := &Allocation{a: al.a, m: al.m, off: al.off + alignUp(size), size: al.size - size, used: al.used - alignUp(size)}
	al.freed = true
	left.setFinalizer()
	right.setFinalizer()
	return left, right, nil
}

// Merge invalidates al and right — two adjacent allocations — and returns
// their union.
func (al *Allocation) Merge(right *Allocation) (*Allocation, error) {
	if al.freed || right.freed {
		return nil, errUseAfterFree
	}
	if al.m != right.m || al.off+al.used != right.off {
		return nil, errors.New("ram: merged allocations are not adjacent")
	}
	merged := &Allocation{a: al.a, m: al.m, off: al.off, size: al.size + right.size, used: al.used + right.used}
	al.freed = true
	right.freed = true
	merged.setFinalizer()
	return merged, nil
}

// setFinalizer installs the GC finalizer of full handle GC: an allocation
// dropped without Free is freed when unreachable, with a leak warning.
func (al *Allocation) setFinalizer() {
	runtime.SetFinalizer(al, func(a *Allocation) {
		if !a.freed {
			fmt.Fprintf(leakLog, "ram: allocation of %d bytes (offset %d) reclaimed by GC without Free\n", a.size, a.off)
			a.Free()
		}
	})
}

// firstFit finds the first free range that fits size bytes.
func firstFit(list []interval, size int) (interval, bool) {
	for _, iv := range list {
		if iv.size >= size {
			return iv, true
		}
	}
	return interval{}, false
}

// carve removes the leading size bytes of iv from the free list, returning
// the remainder to it.
func carve(list []interval, iv interval, size int) []interval {
	out := make([]interval, 0, len(list))
	for _, x := range list {
		if x.off == iv.off && x.size == iv.size {
			if rest := x.size - size; rest > 0 {
				out = append(out, interval{off: x.off + size, size: rest})
			}
			continue
		}
		out = append(out, x)
	}
	return out
}

// insert adds a range to the free list and coalesces; the list stays
// sorted by offset.
func insert(list []interval, iv interval) []interval {
	list = append(list, iv)
	sortByOff(list)
	out := list[:0]
	for _, x := range list {
		if n := len(out); n > 0 && out[n-1].off+out[n-1].size == x.off {
			out[n-1].size += x.size
		} else {
			out = append(out, x)
		}
	}
	return out
}
