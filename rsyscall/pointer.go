package rsyscall

import (
	"errors"
	"fmt"
	"syscall"
)

// ErrStalePointer is returned by any use of a Pointer whose owning thread
// exec'd a program after the pointer was allocated: the thread's arena
// died with the exec'd program, so the pointer can never be valid again.
var ErrStalePointer = errors.New("rsyscall: pointer is invalid: its thread exec'd a program")

// allocAlign aligns arena allocations, so values written into them work as
// aligned syscall arguments.
const allocAlign = 8

// alignUp rounds n up to a multiple of allocAlign.
func alignUp(n int) int { return (n + allocAlign - 1) &^ (allocAlign - 1) }

// arenaAlloc is the parent-side bump allocator state for a thread's arena:
// allocations are carved front to back out of the current 1 MiB chunk, and
// an allocation that does not fit maps the next chunk with a mem-arena op.
// There is no free list: arena memory lives until the thread's program is
// replaced, which invalidates every pointer into it (rsyscall's
// UnlimitedAllocator default). Guarded by Thread.allocMu.
type arenaAlloc struct {
	base uintptr // base address of the current chunk; 0 until the first is mapped
	used int     // bytes already handed out in the current chunk
}

// Pointer is a region of a thread's arena memory: Malloc hands out its
// addresses, Write and Read move bytes between this process and it. For
// pointers of the local thread the bytes live in buf directly; for remote
// threads addr is an address in the thread's server process and transfers
// go over the chunked mem-read/mem-write ops. Any use of a pointer whose
// thread exec'd a program fails: the arena died with it.
type Pointer struct {
	task *Thread // owning thread; nil means this process
	addr uintptr // address of the allocation in the owning thread's arena
	size int     // usable bytes
	buf  []byte  // the allocated bytes; set only for pointers of the local thread
	gen  uint64  // thread generation at allocation; see checkValid
}

// Malloc allocates n bytes in the thread's arena and returns a pointer to
// them. The arena is a per-thread bump allocator over 1 MiB chunks: the
// thread maps each chunk (a mem-arena op for remote threads, an in-process
// mmap for the local thread) and this side bumps within it, growing only
// when the current chunk cannot fit the allocation. There is no free:
// memory is reclaimed only when the thread's program is replaced, which
// also invalidates every pointer handed out before that.
func (t *Thread) Malloc(n int) (*Pointer, error) {
	if n < 0 {
		return nil, syscall.EINVAL
	}
	if n > arenaChunkSize {
		return nil, fmt.Errorf("rsyscall: allocation of %d bytes exceeds the %d-byte arena chunk size", n, arenaChunkSize)
	}
	t.allocMu.Lock()
	defer t.allocMu.Unlock()
	need := alignUp(n)
	if t.alloc.base == 0 || t.alloc.used+need > arenaChunkSize {
		base, err := t.memArena()
		if err != nil {
			return nil, err
		}
		t.alloc = arenaAlloc{base: base}
	}
	addr := t.alloc.base + uintptr(t.alloc.used)
	t.alloc.used += need
	p := &Pointer{addr: addr, size: n, gen: t.gen}
	if t.IsLocal() {
		// The chunk list is shared with the local mem ops, which may
		// append to it concurrently, so look the chunk up under its lock.
		t.arenaMu.Lock()
		buf, ok := findMemChunk(t.arena, addr, n)
		t.arenaMu.Unlock()
		if !ok {
			return nil, fmt.Errorf("rsyscall: allocated address %#x not found in the local arena", addr)
		}
		p.buf = buf
	} else {
		p.task = t
	}
	return p, nil
}

// checkValid fails the use of a pointer whose thread replaced its program
// after the allocation. Threads run their ops sequentially, so the plain
// gen read is in-model; the connection mutex serializes anything that
// slips past it into a dead connection.
func (p *Pointer) checkValid() error {
	if p.task != nil && p.task.gen != p.gen {
		return ErrStalePointer
	}
	return nil
}

// Write copies b into the pointer's memory: a direct copy for pointers of
// the local thread, chunked mem-write ops for remote threads. Writing past
// the pointer's size fails rather than spilling into neighboring arena
// allocations.
func (p *Pointer) Write(b []byte) error {
	if err := p.checkValid(); err != nil {
		return err
	}
	if len(b) > p.size {
		return syscall.EFAULT
	}
	if p.task == nil {
		copy(p.buf, b)
		return nil
	}
	return p.task.memWrite(p.addr, b)
}

// Read returns the first n bytes of the pointer's memory: a copy of the
// local bytes for pointers of the local thread, chunked mem-read ops for
// remote threads.
func (p *Pointer) Read(n int) ([]byte, error) {
	if err := p.checkValid(); err != nil {
		return nil, err
	}
	if n < 0 {
		return nil, syscall.EINVAL
	}
	if n > p.size {
		return nil, syscall.EFAULT
	}
	if p.task == nil {
		out := make([]byte, n)
		copy(out, p.buf)
		return out, nil
	}
	return p.task.memRead(p.addr, n)
}
