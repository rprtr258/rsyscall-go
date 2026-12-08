package ram

import (
	"bytes"
	"errors"

	"integration/rsyscall"
)

// BatchRAM is the RAM a PerformBatch callable works with: allocations are
// carved out of one big block and writes land in the block's image, so a
// whole batch of allocations and writes costs one bulk allocation and one
// memory write. Create one only through PerformBatch; the zero value is
// not usable.
type BatchRAM struct {
	r *RAM
	// record is true on the first run, where nothing is really allocated:
	// requests are sized, values land in image.
	record bool
	// plan holds the sizes handed out on the first run, replayed — and
	// checked for the same sizes in the same order — on the second.
	plan []int
	// next is the block offset the next allocation will get.
	next int
	// image is the block's contents, built up from the recorded writes.
	image []byte
	// block is the real allocation backing every pointer on the second
	// run. Its Free is withheld until the batch ends.
	block *Allocation
	task  *rsyscall.Thread
}

// ErrBatchMismatch is returned by PerformBatch when the callable allocated
// or wrote differently on its two runs: batching needs determinism.
var ErrBatchMismatch = errors.New("ram: batch allocated differently on the second run")

// PerformBatch batches the allocations and writes of fn into one big
// allocation and one memory write: fn runs twice over the same plan, the
// first pass recording sizes and building the block's image, the second
// handing out real pointers into the freshly made block, whose image is
// then written in one go.
//
// The callable must be deterministic: no side effects beyond BatchRAM
// calls, no branching on pointer values, and the same allocations in the
// same order on both runs. A mismatch fails the whole batch with
// ErrBatchMismatch rather than writing a corrupt block.
func PerformBatch[T any](r *RAM, fn func(*BatchRAM) (T, error)) (T, error) {
	var zero T
	// First run: record sizes, build the image, hand out block offsets.
	first := &BatchRAM{r: r, record: true, task: r.Task}
	val, err := fn(first)
	if err != nil {
		return zero, err
	}
	// Second run: one real allocation of the image's size; writes are
	// checked against the image and reads served from it.
	alloc, err := r.Allocator.Malloc(len(first.image))
	if err != nil {
		return zero, err
	}
	second := &BatchRAM{r: r, record: false, task: r.Task, block: alloc, image: first.image, plan: first.plan}
	val, err = fn(second)
	if err != nil {
		alloc.Free()
		return zero, err
	}
	if len(second.plan) != 0 {
		alloc.Free()
		return zero, ErrBatchMismatch
	}
	// The whole block moves in one memory write.
	if err := r.Task.WriteMem(alloc.a.base(alloc.m)+uintptr(alloc.off), first.image); err != nil {
		alloc.Free()
		return zero, err
	}
	return val, nil
}

// MallocN allocates n raw bytes in the batch's block.
func (b *BatchRAM) MallocN(n int) (*Pointer[[]byte], error) {
	return b.malloc(BytesSer{}, n)
}

// BatchMallocS allocates n bytes for values serialized by ser.
func BatchMallocS[T any](b *BatchRAM, ser Serializer[T], n int) (*Pointer[T], error) {
	return b.malloc(ser, n)
}

// BatchPtrBytes writes v into the batch.s block and returns the written
// pointer.
func BatchPtrBytes(b *BatchRAM, v []byte) (*WrittenPointer[[]byte], error) {
	p, err := b.malloc(BytesSer{}, len(v))
	if err != nil {
		return nil, err
	}
	return p.Write(v)
}

// BatchPtrString writes v NUL-terminated into the batch.s block.
func BatchPtrString(b *BatchRAM, v string) (*WrittenPointer[string], error) {
	p, err := b.malloc(StrSer{}, len(v)+1)
	if err != nil {
		return nil, err
	}
	return p.Write(v)
}

// BatchPtr serializes v with ser, allocates its size in the block, and writes
// it in.
func BatchPtr[T any](b *BatchRAM, v T, ser Serializer[T]) (*WrittenPointer[T], error) {
	n := ser.Size(v)
	if n < 0 {
		return nil, errors.New("ram: serializer reported a negative size")
	}
	p, err := b.malloc(ser, n)
	if err != nil {
		return nil, err
	}
	return p.Write(v)
}

// malloc carves n bytes at the batch's next block offset: recorded on the
// first run, replayed against the plan on the second.
func (b *BatchRAM) malloc[T any](ser Serializer[T], n int) (*Pointer[T], error) {
	if n < 0 {
		return nil, errInvalidSize
	}
	off := b.next
	if b.record {
		b.plan = append(b.plan, n)
		b.next += alignUp(n)
		if len(b.image) < b.next {
			grown := make([]byte, b.next)
			copy(grown, b.image)
			b.image = grown
		}
	} else {
		if len(b.plan) == 0 || b.plan[0] != n {
			return nil, ErrBatchMismatch
		}
		b.plan = b.plan[1:]
		// Replay the recorded layout so offsets — and therefore pointer
		// addresses in the real block — match the first run exactly.
		b.next += alignUp(n)
	}
	// The per-pointer allocation view covers just this slice of the block,
	// so offsets and bounds come out right; its Free is withheld — the
	// block frees as a whole. On the record pass there is no block yet:
	// the intercepting writeFn/readFn make the address moot.
	var addr uintptr
	var bm *mapping
	if b.block != nil {
		addr = b.block.a.base(b.block.m) + uintptr(b.block.off) + uintptr(off)
		bm = b.block.m
	}
	alloc := &Allocation{a: b.r.Allocator, m: bm, off: off, size: n, used: alignUp(n), frozen: true}
	p := &Pointer[T]{
		alloc: alloc,
		task:  b.task,
		addr:  addr,
		gen:   b.task.Gen(),
		ser:   ser,
		size:  n,
	}
	batch := b
	if b.record {
		p.writeFn = func(data []byte) error { return batch.recordWrite(off, n, data) }
		p.readFn = func(cnt int) ([]byte, error) { return batch.imageRead(off, cnt) }
	} else {
		p.writeFn = func(data []byte) error { return batch.checkWrite(off, n, data) }
		p.readFn = func(cnt int) ([]byte, error) { return batch.imageRead(off, cnt) }
	}
	return p, nil
}

// recordWrite lays data into the image at a recorded offset.
func (b *BatchRAM) recordWrite(off, size int, data []byte) error {
	if len(data) > size {
		return errors.New("ram: batch write overflows its allocation")
	}
	if off+len(data) > len(b.image) {
		return errors.New("ram: batch write past the block end")
	}
	copy(b.image[off:], data)
	return nil
}

// checkWrite verifies the second run writes the same bytes the first run
// recorded: a mismatch means the callable is not deterministic.
func (b *BatchRAM) checkWrite(off, size int, data []byte) error {
	if len(data) > size {
		return errors.New("ram: batch write overflows its allocation")
	}
	if !bytes.Equal(b.image[off:off+len(data)], data) {
		return ErrBatchMismatch
	}
	return nil
}

// imageRead serves reads from the block image.
func (b *BatchRAM) imageRead(off, n int) ([]byte, error) {
	if n < 0 || n > len(b.image)-off {
		return nil, errors.New("ram: batch read out of bounds")
	}
	out := make([]byte, n)
	copy(out, b.image[off:])
	return out, nil
}
