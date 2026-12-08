package ram

import (
	"encoding/binary"
	"fmt"
	"os"
	"syscall"

	"integration/rsyscall"
	"integration/rsyscall/socket"
	"integration/rsyscall/structs"
)

// SocketTransport is a MemoryTransport moving bytes between this process
// and a thread's address space over a connected socketpair, the original's
// SocketMemoryTransport: the parent-side end lives in this address space
// (plain read/write), the thread-side end lives in the thread, and the
// memsock ops copy between the fd and the thread's arena memory. This is
// the ssh data-channel transport: the pair is created in the ssh thread
// and both ends ride SCM_RIGHTS to the parent, so memory traffic flows
// over the ssh data channel with no process_vm access.
type SocketTransport struct {
	t          *rsyscall.Thread
	remoteNear int
	remote     *rsyscall.FileDescriptor
	local      *os.File
}

// NewSocketTransport creates the socketpair in the thread's context and
// wires up the transport. Both ends arrive as parent-side copies; the
// thread keeps its end, this process keeps the other.
func NewSocketTransport(t *rsyscall.Thread) (*SocketTransport, error) {
	pair, err := socket.Socketpair(t, structs.AF_UNIX, structs.SocketType(structs.SOCK_STREAM), 0)
	if err != nil {
		return nil, fmt.Errorf("ram: socketpair for transport: %w", err)
	}
	localNear, err := pair.A.LocalFD()
	if err != nil {
		return nil, fmt.Errorf("ram: transport local end: %w", err)
	}
	local := os.NewFile(uintptr(localNear), "ram-transport-local")
	if local == nil {
		return nil, syscall.EBADF
	}
	remoteNear, err := pair.B.Near()
	if err != nil {
		local.Close()
		return nil, err
	}
	return &SocketTransport{t: t, remoteNear: remoteNear, remote: pair.B, local: local}, nil
}

// Install sets this transport as the thread's memory transport and returns
// a restore function.
func (s *SocketTransport) Install(t *rsyscall.Thread) (restore func()) {
	prev := t.MemoryTransport()
	rsyscall.SetMemoryTransport(t, s)
	return func() { rsyscall.SetMemoryTransport(t, prev) }
}

// Close closes both ends.
func (s *SocketTransport) Close() error {
	err := s.remote.Close()
	s.local.Close()
	return err
}

// Read reads n bytes at addr in the thread's memory: the thread's end
// pushes arena bytes into the socket, this process's end reads them.
func (s *SocketTransport) Read(addr uintptr, n int) ([]byte, error) {
	if n == 0 {
		return nil, nil
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(s.remoteNear))
	payload = binary.LittleEndian.AppendUint64(payload, uint64(addr))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(n))
	if _, _, err := s.t.Call(0x99, payload, nil); err != nil {
		return nil, fmt.Errorf("ram: memsock-send: %w", err)
	}
	out := make([]byte, n)
	total := 0
	for total < n {
		m, err := s.local.Read(out[total:])
		if m > 0 {
			total += m
		}
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return nil, fmt.Errorf("ram: transport local read: %w", err)
		}
		if m == 0 {
			return nil, syscall.EIO
		}
	}
	return out, nil
}

// Write writes data at addr in the thread's memory: this process's end
// writes the bytes, the thread's end pulls them into arena memory
// (MSG_WAITALL semantics).
func (s *SocketTransport) Write(addr uintptr, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	total := 0
	for total < len(data) {
		m, err := s.local.Write(data[total:])
		if m > 0 {
			total += m
		}
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return fmt.Errorf("ram: transport local write: %w", err)
		}
		if m == 0 {
			return syscall.EIO
		}
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(s.remoteNear))
	payload = binary.LittleEndian.AppendUint64(payload, uint64(addr))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(len(data)))
	if _, _, err := s.t.Call(0x98, payload, nil); err != nil {
		return fmt.Errorf("ram: memsock-read: %w", err)
	}
	return nil
}
