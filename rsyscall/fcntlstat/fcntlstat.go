// Package fcntlstat ports the rsyscall "fcntl" and "stat" modules to Go:
// fcntl descriptor and status flags, flock, file status (fstat/fstatat)
// with mode helpers, minimal termios (tcgetattr/tcsetattr), and sysinfo.
//
// Ops 0x20–0x27 "Op number registry"; handlers register in
// init so test-binary servers (which re-exec and run every package init)
// serve them automatically. Syscalls run in the fd's owning task's context
// (rsyscall.FileDescriptor.Location) or in the given thread's context;
// local targets run direct syscalls, remote targets go over the wire via
// rsyscall.Thread.Call carrying the near fd number in the payload.
package fcntlstat

import (
	"encoding/binary"
	"fmt"
	"syscall"

	"integration/rsyscall"
)

// Ops owned by fcntlstat, "Op number registry" (0x20–0x27).
const (
	OpFcntlFd   byte = 0x20 // fcntl F_GETFD / F_SETFD
	OpFcntlFl   byte = 0x21 // fcntl F_GETFL / F_SETFL
	OpFlock     byte = 0x22
	OpFstat     byte = 0x23
	OpFstatat   byte = 0x24
	OpTcgetattr byte = 0x25
	OpTcsetattr byte = 0x26
	OpSysinfo   byte = 0x27
)

func init() {
	rsyscall.RegisterOp(OpFcntlFd, "fcntl-fd", handleFcntlFd)
	rsyscall.RegisterOp(OpFcntlFl, "fcntl-fl", handleFcntlFl)
	rsyscall.RegisterOp(OpFlock, "flock", handleFlock)
	rsyscall.RegisterOp(OpFstat, "fstat", handleFstat)
	rsyscall.RegisterOp(OpFstatat, "fstatat", handleFstatat)
	rsyscall.RegisterOp(OpTcgetattr, "tcgetattr", handleTcgetattr)
	rsyscall.RegisterOp(OpTcsetattr, "tcsetattr", handleTcsetattr)
	rsyscall.RegisterOp(OpSysinfo, "sysinfo", handleSysinfo)
}

// OpenFlags are the open(2)-style status flags read and written through
// fcntl F_GETFL/F_SETFL. F_SETFL only applies the mutable subset
// (O_APPEND, O_ASYNC, O_DIRECT, O_NOATIME, O_NONBLOCK).
type OpenFlags uint32

const (
	O_RDONLY    OpenFlags = syscall.O_RDONLY
	O_WRONLY    OpenFlags = syscall.O_WRONLY
	O_RDWR      OpenFlags = syscall.O_RDWR
	O_ACCMODE   OpenFlags = syscall.O_ACCMODE
	O_APPEND    OpenFlags = syscall.O_APPEND
	O_NONBLOCK  OpenFlags = syscall.O_NONBLOCK
	O_ASYNC     OpenFlags = syscall.O_ASYNC
	O_DIRECT    OpenFlags = syscall.O_DIRECT
	O_NOATIME   OpenFlags = syscall.O_NOATIME
	O_CLOEXEC   OpenFlags = syscall.O_CLOEXEC
	O_CREAT     OpenFlags = syscall.O_CREAT
	O_EXCL      OpenFlags = syscall.O_EXCL
	O_TRUNC     OpenFlags = syscall.O_TRUNC
	O_DIRECTORY OpenFlags = syscall.O_DIRECTORY
	O_NOFOLLOW  OpenFlags = syscall.O_NOFOLLOW
)

// FdFlags are the file descriptor flags managed by fcntl F_GETFD/F_SETFD.
type FdFlags uint32

// FD_CLOEXEC closes the descriptor on exec.
const FD_CLOEXEC FdFlags = FdFlags(syscall.FD_CLOEXEC)

// FlockOp is a flock(2) operation: LOCK_SH/LOCK_EX/LOCK_UN, optionally
// combined with LOCK_NB.
type FlockOp int

const (
	LOCK_SH FlockOp = FlockOp(syscall.LOCK_SH)
	LOCK_EX FlockOp = FlockOp(syscall.LOCK_EX)
	LOCK_UN FlockOp = FlockOp(syscall.LOCK_UN)
	LOCK_NB FlockOp = FlockOp(syscall.LOCK_NB)
)

// fcntl subcommands inside the fcntl-fd / fcntl-fl op payloads.
const (
	fcntlSubGet byte = 0
	fcntlSubSet byte = 1
)

// fcntlRequest encodes the shared request shape of the fcntl and flock
// ops: the near fd, the get/set subcommand, and one argument word.
func fcntlRequest(near int, sub byte, arg uint32) []byte {
	payload := make([]byte, 9)
	binary.LittleEndian.PutUint32(payload[0:4], uint32(near))
	payload[4] = sub
	binary.LittleEndian.PutUint32(payload[5:9], arg)
	return payload
}

// fdTask returns the fd's owning thread (nil for this process) and the
// number it has there, the two things every fd-targeted op needs.
func fdTask(fd *rsyscall.FileDescriptor) (*rsyscall.Thread, int, error) {
	task, near, err := fd.Location()
	if err != nil {
		return nil, -1, err
	}
	return task, near, nil
}

// closeStrayFds closes fds the request layer received but the op does not
// use, so a malformed request cannot leak descriptors into the server.
func closeStrayFds(fds []int) {
	for _, fd := range fds {
		syscall.Close(fd)
	}
}

// FcntlGetFd returns the file descriptor flags of fd (FD_CLOEXEC is the
// only one Linux defines).
func FcntlGetFd(fd *rsyscall.FileDescriptor) (FdFlags, error) {
	flags, err := fcntlGet(fd, OpFcntlFd, syscall.F_GETFD, "fcntl-fd")
	return FdFlags(flags), err
}

// FcntlSetFd sets the file descriptor flags of fd.
func FcntlSetFd(fd *rsyscall.FileDescriptor, flags FdFlags) error {
	return fcntlApply(fd, OpFcntlFd, syscall.F_SETFD, uint32(flags))
}

// FcntlGetFl returns the status flags of fd (the O_ constants).
func FcntlGetFl(fd *rsyscall.FileDescriptor) (OpenFlags, error) {
	flags, err := fcntlGet(fd, OpFcntlFl, syscall.F_GETFL, "fcntl-fl")
	return OpenFlags(flags), err
}

// FcntlSetFl sets the status flags of fd.
func FcntlSetFl(fd *rsyscall.FileDescriptor, flags OpenFlags) error {
	return fcntlApply(fd, OpFcntlFl, syscall.F_SETFL, uint32(flags))
}

// fcntlGet reads one fcntl flag word from fd, directly for a local fd or
// via op on the owning thread's server; name names the op for reply-error
// context.
func fcntlGet(fd *rsyscall.FileDescriptor, op byte, cmd int, name string) (uint32, error) {
	task, near, err := fdTask(fd)
	if err != nil {
		return 0, err
	}
	if task == nil {
		r1, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(near), uintptr(cmd), 0)
		if errno != 0 {
			return 0, errno
		}
		return uint32(r1), nil
	}
	body, _, err := task.Call(op, fcntlRequest(near, fcntlSubGet, 0), nil)
	if err != nil {
		return 0, err
	}
	if len(body) != 4 {
		return 0, fmt.Errorf("fcntlstat: %s get returned malformed reply", name)
	}
	return binary.LittleEndian.Uint32(body), nil
}

// fcntlApply writes one fcntl flag word on fd, directly for a local fd or
// via op on the owning thread's server.
func fcntlApply(fd *rsyscall.FileDescriptor, op byte, cmd int, arg uint32) error {
	task, near, err := fdTask(fd)
	if err != nil {
		return err
	}
	if task == nil {
		_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(near), uintptr(cmd), uintptr(arg))
		if errno != 0 {
			return errno
		}
		return nil
	}
	_, _, err = task.Call(op, fcntlRequest(near, fcntlSubSet, arg), nil)
	return err
}

// Flock applies or removes an advisory lock on the fd's open file
// description: LOCK_SH or LOCK_EX to acquire, LOCK_UN to release, LOCK_NB
// to fail with EWOULDBLOCK instead of blocking.
func Flock(fd *rsyscall.FileDescriptor, op FlockOp) error {
	task, near, err := fdTask(fd)
	if err != nil {
		return err
	}
	if task == nil {
		return syscall.Flock(near, int(op))
	}
	payload := make([]byte, 8)
	binary.LittleEndian.PutUint32(payload[0:4], uint32(near))
	binary.LittleEndian.PutUint32(payload[4:8], uint32(op))
	_, _, err = task.Call(OpFlock, payload, nil)
	return err
}

// handleFcntlFd serves op 0x20: fcntl F_GETFD (sub 0, reply body is the
// flag word) or F_SETFD (sub 1) on the near fd.
func handleFcntlFd(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	return handleFcntl(payload, fdArgs, syscall.F_GETFD, syscall.F_SETFD)
}

// handleFcntlFl serves op 0x21: fcntl F_GETFL / F_SETFL on the near fd.
func handleFcntlFl(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	return handleFcntl(payload, fdArgs, syscall.F_GETFL, syscall.F_SETFL)
}

// handleFcntl is the shared server path of the fcntl ops. The payload's
// near fd names an entry of the server's own fd table, so no SCM_RIGHTS
// round-trip is involved.
func handleFcntl(payload []byte, fdArgs []int, getCmd, setCmd int) ([]byte, []int, int32) {
	closeStrayFds(fdArgs)
	if len(payload) != 9 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	sub := payload[4]
	arg := binary.LittleEndian.Uint32(payload[5:9])
	switch sub {
	case fcntlSubGet:
		r1, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(near), uintptr(getCmd), 0)
		if errno != 0 {
			return nil, nil, int32(errno)
		}
		return binary.LittleEndian.AppendUint32(nil, uint32(r1)), nil, 0
	case fcntlSubSet:
		_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(near), uintptr(setCmd), uintptr(arg))
		if errno != 0 {
			return nil, nil, int32(errno)
		}
		return nil, nil, 0
	default:
		return nil, nil, int32(syscall.EINVAL)
	}
}

// handleFlock serves op 0x22: flock(2) on the near fd.
func handleFlock(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	closeStrayFds(fdArgs)
	if len(payload) != 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	op := binary.LittleEndian.Uint32(payload[4:8])
	if err := syscall.Flock(near, int(op)); err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return nil, nil, 0
}
