package ram

import (
	"fmt"

	"integration/rsyscall"
)

// Serializer moves values of type T between Go and rsyscall memory: Size
// reports the wire size of a value (constant for fixed-size types), the
// To/From pair converts. BytesSer and StrSer serve the variable-size
// builtins; NewStructSerializer adapts the structs.Serializable types.
type Serializer[T any] interface {
	Size(v T) int
	ToBytes(v T) ([]byte, error)
	FromBytes(b []byte) (T, error)
}

// BytesSer is the Serializer for raw bytes; use MallocN with it for
// untyped space.
type BytesSer struct{}

// Size returns the byte length.
func (BytesSer) Size(v []byte) int { return len(v) }

// ToBytes returns v itself.
func (BytesSer) ToBytes(v []byte) ([]byte, error) { return v, nil }

// FromBytes returns b itself.
func (BytesSer) FromBytes(b []byte) ([]byte, error) { return b, nil }

// StrSer is the Serializer for strings: NUL-terminated, like every string
// a syscall takes.
type StrSer struct{}

// Size returns len(v)+1 for the terminating NUL.
func (StrSer) Size(v string) int { return len(v) + 1 }

// ToBytes appends the terminating NUL.
func (StrSer) ToBytes(v string) ([]byte, error) {
	out := make([]byte, len(v)+1)
	copy(out, v)
	return out, nil
}

// FromBytes strips the terminating NUL.
func (StrSer) FromBytes(b []byte) (string, error) {
	if len(b) > 0 && b[len(b)-1] == 0 {
		b = b[:len(b)-1]
	}
	return string(b), nil
}

// NewStructSerializer adapts one structs.Serializable type into a
// Serializer of it: size is the constant wire size, to/from marshal and
// unmarshal values. For the common fixed types use the ready Int32Ser,
// Int64Ser, Uint32Ser, Uint64Ser vars.
func NewStructSerializer[T any](size int, to func(T) []byte, from func(T, []byte) (T, error)) Serializer[T] {
	return structSer[T]{size: size, to: to, from: from}
}

type structSer[T any] struct {
	size int
	to   func(T) []byte
	from func(T, []byte) (T, error)
}

func (s structSer[T]) Size(v T) int                { return s.size }
func (s structSer[T]) ToBytes(v T) ([]byte, error) { return s.to(v), nil }
func (s structSer[T]) FromBytes(b []byte) (T, error) {
	var v T
	if len(b) < s.size {
		return v, fmt.Errorf("ram: %d bytes is short for a %d-byte value", len(b), s.size)
	}
	return s.from(v, b)
}

// RAM is the central user-friendly facade for memory operations on one
// thread's address space: it allocates typed pointers and moves values in
// and out. Every thread conceptually owns one, like the original's
// thread.ram; make it with NewRAM.
type RAM struct {
	Task      *rsyscall.Thread
	Allocator *Allocator
}

// NewRAM creates a RAM facade allocating in t's context: an allocator
// backed by mappings made in t, values moved by t's memory transport.
func NewRAM(t *rsyscall.Thread) *RAM {
	return &RAM{Task: t, Allocator: NewAllocator(t)}
}

// Pointer is a region of memory in the RAM's thread, holding values
// serialized by ser. Write puts a value in (yielding a WrittenPointer),
// Read takes one out; Reinterpret re-types the same memory. Like every
// memory handle, a pointer of a thread that exec'd a program is stale and
// every use fails with rsyscall.ErrStalePointer.
type Pointer[T any] struct {
	alloc *Allocation
	task  *rsyscall.Thread
	addr  uintptr // absolute address in the task's address space
	gen   uint64  // thread generation at creation; see checkValid
	ser   Serializer[T]
	size  int
	// consumed marks a pointer whose allocation was taken by Split or
	// Free: further use is stale.
	consumed bool
	// writeFn/readFn replace the direct memory access when set — batch
	// pointers route through their batch's block image this way.
	writeFn func(b []byte) error
	readFn  func(n int) ([]byte, error)
}

// WrittenPointer is a Pointer whose contents are known to hold Value: what
// every ptr call returns and syscalls take as arguments.
type WrittenPointer[T any] struct {
	*Pointer[T]
	Value T
}

// MallocN allocates n raw bytes: the untyped malloc, like ram.malloc(bytes, n).
func (r *RAM) MallocN(n int) (*Pointer[[]byte], error) {
	return r.mallocSer(BytesSer{}, n)
}

// Malloc allocates typed space sized by ser for its zero value: the
// fixed-size malloc. For variable-size values use MallocN or ptr.
func Malloc[T any](r *RAM, ser Serializer[T]) (*Pointer[T], error) {
	return r.mallocSer(ser, ser.Size(*new(T)))
}

// MallocS allocates space of explicit size n for values serialized by ser.
func MallocS[T any](r *RAM, ser Serializer[T], n int) (*Pointer[T], error) {
	return r.mallocSer(ser, n)
}

// mallocSer is the shared allocation path.
func (r *RAM) mallocSer[T any](ser Serializer[T], n int) (*Pointer[T], error) {
	alloc, err := r.Allocator.Malloc(n)
	if err != nil {
		return nil, err
	}
	return r.pointer(alloc, ser), nil
}

// pointer builds a typed pointer on an allocation.
func (r *RAM) pointer[T any](alloc *Allocation, ser Serializer[T]) *Pointer[T] {
	return &Pointer[T]{
		alloc: alloc,
		task:  r.Task,
		addr:  alloc.a.base(alloc.m) + uintptr(alloc.off),
		gen:   r.Task.Gen(),
		ser:   ser,
		size:  alloc.size,
	}
}

// Addr returns the pointer's address in its thread's address space.
func (p *Pointer[T]) Addr() uintptr { return p.addr }

// Size returns the pointer's size in bytes.
func (p *Pointer[T]) Size() int { return p.size }

// checkValid fails the use of a pointer whose thread replaced its program
// after the pointer was made: the mappings died with the exec.
func (p *Pointer[T]) checkValid() error {
	if p.consumed {
		return rsyscall.ErrStalePointer
	}
	if p.task.Gen() != p.gen {
		return rsyscall.ErrStalePointer
	}
	return nil
}

// writeBytes moves b into the pointer's memory.
func (p *Pointer[T]) writeBytes(b []byte) error {
	if p.writeFn != nil {
		return p.writeFn(b)
	}
	if err := p.checkValid(); err != nil {
		return err
	}
	if len(b) > p.size {
		return fmt.Errorf("ram: writing %d bytes into a %d-byte pointer", len(b), p.size)
	}
	if data := p.alloc.m.m.Bytes(); data != nil {
		copy(data[p.alloc.off:p.alloc.off+p.size], b)
		return nil
	}
	return p.task.WriteMem(p.addr, b)
}

// readBytes takes the first n bytes out of the pointer's memory.
func (p *Pointer[T]) readBytes(n int) ([]byte, error) {
	if p.readFn != nil {
		return p.readFn(n)
	}
	if err := p.checkValid(); err != nil {
		return nil, err
	}
	if n < 0 || n > p.size {
		return nil, fmt.Errorf("ram: reading %d bytes from a %d-byte pointer", n, p.size)
	}
	if data := p.alloc.m.m.Bytes(); data != nil {
		out := make([]byte, n)
		copy(out, data[p.alloc.off:p.alloc.off+n])
		return out, nil
	}
	return p.task.ReadMem(p.addr, n)
}

// Write serializes v and moves it into the pointer's memory, returning the
// written pointer. The value must fit the pointer's size.
func (p *Pointer[T]) Write(v T) (*WrittenPointer[T], error) {
	b, err := p.ser.ToBytes(v)
	if err != nil {
		return nil, err
	}
	if err := p.writeBytes(b); err != nil {
		return nil, err
	}
	return &WrittenPointer[T]{Pointer: p, Value: v}, nil
}

// Read takes the pointer's value out of its memory.
func (p *Pointer[T]) Read() (T, error) {
	var zero T
	b, err := p.readBytes(p.size)
	if err != nil {
		return zero, err
	}
	return p.ser.FromBytes(b)
}

// Split invalidates p and returns two adjacent pointers of the same type:
// the first n bytes and the remainder. Their values are unknown until
// written.
func (p *Pointer[T]) Split(n int) (*Pointer[T], *Pointer[T], error) {
	left, right, err := p.alloc.Split(n)
	if err != nil {
		return nil, nil, err
	}
	// Splitting consumes the parent, like the original's ownership rules.
	p.consumed = true
	return retype(p, left, p.ser), retype(p, right, p.ser), nil
}

// retype builds a pointer of type U on a fresh allocation, carrying over
// the task and generation of the source pointer.
func retype[T, U any](src *Pointer[T], alloc *Allocation, ser Serializer[U]) *Pointer[U] {
	return &Pointer[U]{
		alloc: alloc,
		task:  src.task,
		addr:  alloc.a.base(alloc.m) + uintptr(alloc.off),
		gen:   src.gen,
		ser:   ser,
		size:  alloc.size,
	}
}

// Free releases the pointer's allocation; the pointer goes stale.
func (p *Pointer[T]) Free() {
	p.consumed = true
	p.alloc.Free()
}

// Reinterpret re-types the same memory as U, serialized by ser: the size
// stays the pointer's size, so the value must fit.
func Reinterpret[T, U any](p *Pointer[T], ser Serializer[U]) *Pointer[U] {
	return &Pointer[U]{
		alloc: p.alloc,
		task:  p.task,
		addr:  p.addr,
		gen:   p.gen,
		ser:   ser,
		size:  p.size,
	}
}

// Ptr serializes v, allocates exactly the serialized size, writes it in,
// and returns the written pointer: the ergonomic malloc, like the
// original's ram.ptr.
func Ptr[T any](r *RAM, v T, ser Serializer[T]) (*WrittenPointer[T], error) {
	b, err := ser.ToBytes(v)
	if err != nil {
		return nil, err
	}
	alloc, err := r.Allocator.Malloc(len(b))
	if err != nil {
		return nil, err
	}
	p := r.pointer(alloc, ser)
	w, err := p.Write(v)
	if err != nil {
		alloc.Free()
		return nil, err
	}
	return w, nil
}

// PtrBytes writes b into memory and returns the written pointer.
func PtrBytes(r *RAM, v []byte) (*WrittenPointer[[]byte], error) {
	return Ptr(r, v, BytesSer{})
}

// PtrString writes v NUL-terminated into memory and returns the written
// pointer.
func PtrString(r *RAM, v string) (*WrittenPointer[string], error) {
	return Ptr(r, v, StrSer{})
}

// base returns the mapping's base address in the task's address space.
func (a *Allocator) base(m *mapping) uintptr { return m.m.Addr() }
