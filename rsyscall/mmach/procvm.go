package mmach

import (
	"encoding/binary"
	"errors"
	"syscall"

	"golang.org/x/sys/unix"

	"integration/rsyscall"
)

// ProcVMRead reads n bytes at addr in the thread's address space, without
// the arena restriction of the mem-read op: the ram package's mappings and
// any other mmap'd region are reachable. It uses process_vm_readv, so an
// unmapped address fails with EFAULT instead of crashing the server.
func ProcVMRead(t *rsyscall.Thread, addr uintptr, n int) ([]byte, error) {
	if t == nil {
		return nil, errNilThread
	}
	if n < 0 {
		return nil, syscall.EINVAL
	}
	if t.IsLocal() {
		return procvmSelfRead(syscall.Getpid(), addr, n)
	}
	out := make([]byte, 0, n)
	for remaining := n; remaining > 0; {
		chunk := rsyscall.MaxBody
		if chunk > remaining {
			chunk = remaining
		}
		payload := binary.LittleEndian.AppendUint64(nil, uint64(addr))
		payload = binary.LittleEndian.AppendUint32(payload, uint32(chunk))
		body, err := wireCall(t, opProcVMRead, payload)
		if err != nil {
			return nil, err
		}
		if len(body) == 0 || len(body) > chunk {
			return nil, errors.New("rsyscall/mmach: procvm-read returned the wrong number of bytes")
		}
		out = append(out, body...)
		addr += uintptr(len(body))
		remaining -= len(body)
	}
	return out, nil
}

// ProcVMWrite writes data at addr in the thread's address space, without
// the arena restriction of the mem-write op. It uses process_vm_writev, so
// an unmapped address fails with EFAULT instead of crashing the server.
func ProcVMWrite(t *rsyscall.Thread, addr uintptr, data []byte) error {
	if t == nil {
		return errNilThread
	}
	if t.IsLocal() {
		return procvmSelfWrite(syscall.Getpid(), addr, data)
	}
	// The addr field leaves room for the data inside the u16 payload limit.
	const chunk = rsyscall.MaxPayload - 8
	for len(data) > 0 {
		n := chunk
		if n > len(data) {
			n = len(data)
		}
		payload := binary.LittleEndian.AppendUint64(nil, uint64(addr))
		payload = append(payload, data[:n]...)
		if _, err := wireCall(t, opProcVMWrite, payload); err != nil {
			return err
		}
		addr += uintptr(n)
		data = data[n:]
	}
	return nil
}

// procvmSelfRead reads the process's own memory at addr with
// process_vm_readv: an unmapped address returns EFAULT rather than
// faulting the caller. Used by the local paths and the server handlers.
func procvmSelfRead(pid int, addr uintptr, n int) ([]byte, error) {
	out := make([]byte, n)
	local := []unix.Iovec{{Base: &out[0], Len: uint64(n)}}
	remote := []unix.RemoteIovec{{Base: addr, Len: n}}
	nr, err := unix.ProcessVMReadv(pid, local, remote, 0)
	if err != nil {
		return nil, err
	}
	return out[:nr], nil
}

// procvmSelfWrite writes the process's own memory at addr with
// process_vm_writev.
func procvmSelfWrite(pid int, addr uintptr, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	local := []unix.Iovec{{Base: &data[0], Len: uint64(len(data))}}
	remote := []unix.RemoteIovec{{Base: addr, Len: len(data)}}
	_, err := unix.ProcessVMWritev(pid, local, remote, 0)
	return err
}
