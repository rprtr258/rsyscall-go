package rsyscall

import (
	"encoding/binary"
	"errors"
	"syscall"
	"unsafe"
)

// The client side of the memory ops: the thread's arena is a set of mapped
// chunks addressed by their base, and these helpers move bytes between this
// process and those addresses. Memory payloads larger than the wire limit
// are chunked across multiple mem-read/mem-write calls. Arena memory is
// never freed here; the Pointer model in pointer.go owns the allocator and
// its lifetime.

// MemoryTransport moves bytes between this process and the thread's
// address space. The default transport uses the mem-read/mem-write ops
// against the thread's arena; a transport set with SetMemoryTransport
// (the ssh data-channel transport) replaces it for both.
type MemoryTransport interface {
	Read(addr uintptr, n int) ([]byte, error)
	Write(addr uintptr, data []byte) error
}

// SetMemoryTransport installs a transport used for all memory reads and
// writes of t from now on: the ssh socket transport routes them over its
// data channel this way. Pass nil to restore the default arena ops.
func SetMemoryTransport(t *Thread, xport MemoryTransport) {
	t.allocMu.Lock()
	t.memXport = xport
	t.allocMu.Unlock()
}

// MemoryTransport returns the thread's current memory transport, or nil
// for the default arena ops.
func (t *Thread) MemoryTransport() MemoryTransport {
	t.allocMu.Lock()
	defer t.allocMu.Unlock()
	return t.memXport
}

// ReadMem reads n bytes at addr in the thread's memory. Exported for the
// memory transports of domain packages (ram, epoll): this is the same
// chunked mem-read path Pointer.Read uses.
func (t *Thread) ReadMem(addr uintptr, n int) ([]byte, error) {
	t.allocMu.Lock()
	xport := t.memXport
	t.allocMu.Unlock()
	if xport != nil {
		return xport.Read(addr, n)
	}
	return t.memRead(addr, n)
}

// WriteMem writes data at addr in the thread's memory. Exported for the
// memory transports of domain packages (ram, epoll): this is the same
// chunked mem-write path Pointer.Write uses.
func (t *Thread) WriteMem(addr uintptr, data []byte) error {
	t.allocMu.Lock()
	xport := t.memXport
	t.allocMu.Unlock()
	if xport != nil {
		return xport.Write(addr, data)
	}
	return t.memWrite(addr, data)
}

// memArena maps a fresh arena chunk in the thread's context and returns its
// base address.
func (t *Thread) memArena() (uintptr, error) {
	if t.IsLocal() {
		data, err := syscall.Mmap(-1, 0, ArenaChunkSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS)
		if err != nil {
			return 0, err
		}
		base := uintptr(unsafe.Pointer(&data[0]))
		t.arenaMu.Lock()
		t.arena = append(t.arena, memChunk{base: base, data: data})
		t.arenaMu.Unlock()
		return base, nil
	}
	body, _, err := t.call(opMemArena, nil, nil)
	if err != nil {
		return 0, err
	}
	if len(body) < 8 {
		return 0, errors.New("rsyscall: mem-arena returned malformed reply")
	}
	return uintptr(binary.LittleEndian.Uint64(body)), nil
}

// memWrite writes data at addr in the thread's memory.
func (t *Thread) memWrite(addr uintptr, data []byte) error {
	if t.IsLocal() {
		t.arenaMu.Lock()
		defer t.arenaMu.Unlock()
		mem, ok := findMemChunk(t.arena, addr, len(data))
		if !ok {
			return syscall.EFAULT
		}
		copy(mem, data)
		return nil
	}
	// The addr field leaves room for the data inside the u16 payload limit.
	const chunk = MaxPayload - 8
	for len(data) > 0 {
		n := chunk
		if n > len(data) {
			n = len(data)
		}
		payload := binary.LittleEndian.AppendUint64(nil, uint64(addr))
		payload = append(payload, data[:n]...)
		if _, _, err := t.call(opMemWrite, payload, nil); err != nil {
			return err
		}
		addr += uintptr(n)
		data = data[n:]
	}
	return nil
}

// memRead reads n bytes at addr in the thread's memory.
func (t *Thread) memRead(addr uintptr, n int) ([]byte, error) {
	if t.IsLocal() {
		t.arenaMu.Lock()
		defer t.arenaMu.Unlock()
		mem, ok := findMemChunk(t.arena, addr, n)
		if !ok {
			return nil, syscall.EFAULT
		}
		out := make([]byte, n)
		copy(out, mem)
		return out, nil
	}
	out := make([]byte, 0, n)
	// Reply bodies are bounded by the u16 reply length field.
	for remaining := n; remaining > 0; {
		chunk := MaxBody
		if chunk > remaining {
			chunk = remaining
		}
		payload := binary.LittleEndian.AppendUint64(nil, uint64(addr))
		payload = binary.LittleEndian.AppendUint32(payload, uint32(chunk))
		body, _, err := t.call(opMemRead, payload, nil)
		if err != nil {
			return nil, err
		}
		if len(body) != chunk {
			return nil, errors.New("rsyscall: mem-read returned the wrong number of bytes")
		}
		out = append(out, body...)
		addr += uintptr(chunk)
		remaining -= chunk
	}
	return out, nil
}
