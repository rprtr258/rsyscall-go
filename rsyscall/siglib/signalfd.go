package siglib

import (
	"encoding/binary"
	"syscall"
	"unsafe"

	"integration/rsyscall"
)

// Flags of signalfd2, per signalfd(2).
const (
	SfdNonblock = 0o4000    // O_NONBLOCK on the descriptor
	SfdCloexec  = 0o2000000 // close-on-exec on the descriptor
)

// Signalfd creates a descriptor in t's context that reads the signals in
// mask as siginfo structs, and returns a handle on it. The kernel queues a
// signal to the descriptor only while that signal is blocked in the task
// reading it — block it first with Sigprocmask — and this port's servers
// are multithreaded Go processes, so see the package comment for what
// stays pending where. It ports rsyscall's signal.signalfd.
func Signalfd(t *rsyscall.Thread, mask Sigset, flags uint32) (*rsyscall.FileDescriptor, error) {
	if localThread(t) {
		fd, errno := signalfd4(^uintptr(0), uint64(mask), flags)
		if errno != 0 {
			return nil, errno
		}
		return t.InheritFD(int(fd)), nil
	}
	payload := binary.LittleEndian.AppendUint64(nil, uint64(mask))
	payload = binary.LittleEndian.AppendUint32(payload, flags)
	body, retFds, err := t.Call(opSignalfd, payload, nil)
	if err != nil {
		return nil, err
	}
	return createdFD(t, body, retFds)
}

// signalfd4 is the shared client and server path for Signalfd: fd
// ^uintptr(0) creates a new descriptor.
func signalfd4(fd uintptr, mask uint64, flags uint32) (uintptr, syscall.Errno) {
	var set [1]uint64
	set[0] = mask
	newfd, _, errno := syscall.RawSyscall6(syscall.SYS_SIGNALFD4, fd, uintptr(unsafe.Pointer(&set[0])), 8, uintptr(flags), 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return newfd, 0
}

// handleSignalfd serves the signalfd op: payload is the sigset word and
// the flags; the reply is the near number and the SCM copy of the new
// descriptor.
func handleSignalfd(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 12 {
		return nil, nil, int32(syscall.EINVAL)
	}
	fd, errno := signalfd4(^uintptr(0), binary.LittleEndian.Uint64(payload[0:8]), binary.LittleEndian.Uint32(payload[8:12]))
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	return binary.LittleEndian.AppendUint32(nil, uint32(fd)), []int{int(fd)}, 0
}
