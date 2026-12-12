package siglib

import (
	"encoding/binary"
	"syscall"

	"integration/rsyscall"
)

// Flags of eventfd2, per eventfd(2).
const (
	EfdSemaphore = 0o1       // reads return 1 and decrement, instead of the counter
	EfdNonblock  = 0o4000    // O_NONBLOCK on the descriptor
	EfdCloexec   = 0o2000000 // close-on-exec on the descriptor
)

// Eventfd creates an eventfd in t's context, an unsigned 64-bit counter
// that read(2) blocks on until nonzero and write(2) adds to (or waits on
// with EfdSemaphore and EfdNonblock semantics per eventfd(2)), and returns
// a handle on it. Reading and writing the counter is the reader/writer
// side's business (rsyscall/unistd's read and write ops); Eventfd creates
// the descriptor and ports rsyscall's sys.eventfd Eventfd.
func Eventfd(t *rsyscall.Thread, initval uint32, flags uint32) (*rsyscall.FileDescriptor, error) {
	if localThread(t) {
		fd, _, errno := syscall.RawSyscall(syscall.SYS_EVENTFD2, uintptr(initval), uintptr(flags), 0)
		if errno != 0 {
			return nil, errno
		}
		return t.InheritFD(int(fd)), nil
	}
	payload := binary.LittleEndian.AppendUint32(nil, initval)
	payload = binary.LittleEndian.AppendUint32(payload, flags)
	body, retFds, err := t.Call(opEventfd, payload, nil)
	if err != nil {
		return nil, err
	}
	return createdFD(t, body, retFds)
}

// handleEventfd serves the eventfd op: payload is the initial value and
// the flags; the reply is the near number and the SCM copy of the new
// descriptor.
func handleEventfd(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	fd, _, errno := syscall.RawSyscall(syscall.SYS_EVENTFD2, uintptr(binary.LittleEndian.Uint32(payload[0:4])), uintptr(binary.LittleEndian.Uint32(payload[4:8])), 0)
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	return binary.LittleEndian.AppendUint32(nil, uint32(fd)), []int{int(fd)}, 0
}
