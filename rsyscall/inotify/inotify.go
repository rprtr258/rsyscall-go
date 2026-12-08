//go:build linux

package inotify

import (
	"encoding/binary"
	"errors"
	"syscall"

	"integration/rsyscall"
)

// Op numbers for the inotify range, per design.md.
const (
	opInotifyInit1    byte = 0x60
	opInotifyAddWatch byte = 0x61
	opInotifyRmWatch  byte = 0x62
)

func init() {
	rsyscall.RegisterOp(opInotifyInit1, "inotify-init1", handleInotifyInit1)
	rsyscall.RegisterOp(opInotifyAddWatch, "inotify-add-watch", handleInotifyAddWatch)
	rsyscall.RegisterOp(opInotifyRmWatch, "inotify-rm-watch", handleInotifyRmWatch)
}

// ErrRemoteThread is returned by thread-parameterized calls on a remote
// thread: issuing an op on a remote thread needs the core's client-side op
// entry point, which the core does not expose (see REPORT.md at the module
// root).
var ErrRemoteThread = errors.New("inotify: remote threads are not supported: the core exposes no client-side op entry point")

// isLocal reports whether syscalls for t run in this process.
func isLocal(t *rsyscall.Thread) bool {
	return t == nil || t == rsyscall.LocalThread
}

// Instance is a handle on an inotify instance in a thread's context: the
// watches live on its fd, and reading events anywhere drains the shared
// kernel queue. Close is idempotent; any later use of the instance returns
// rsyscall.ErrClosedHandle.
type Instance struct {
	fd int
}

// Init1 creates an inotify instance in the thread's context with the given
// IN_CLOEXEC/IN_NONBLOCK flags. On the local thread the syscall runs
// directly in this process. Relative watch paths resolve against the
// thread's working directory.
func Init1(t *rsyscall.Thread, flags uint32) (*Instance, error) {
	if !isLocal(t) {
		return nil, ErrRemoteThread
	}
	fd, err := syscall.InotifyInit1(int(flags))
	if err != nil {
		return nil, err
	}
	return &Instance{fd: fd}, nil
}

// checkOpen fails the use of a closed instance.
func (i *Instance) checkOpen() error {
	if i.fd < 0 {
		return rsyscall.ErrClosedHandle
	}
	return nil
}

// AddWatch adds a watch on path with the given event mask and returns the
// watch descriptor. The path is resolved in the instance's context.
func (i *Instance) AddWatch(path string, mask uint32) (int32, error) {
	if err := i.checkOpen(); err != nil {
		return 0, err
	}
	wd, err := syscall.InotifyAddWatch(i.fd, path, mask)
	if err != nil {
		return 0, err
	}
	return int32(wd), nil
}

// RmWatch removes the watch with the given descriptor; the kernel queues
// an IN_IGNORED event for it.
func (i *Instance) RmWatch(wd int32) error {
	if err := i.checkOpen(); err != nil {
		return err
	}
	_, err := syscall.InotifyRmWatch(i.fd, uint32(wd))
	return err
}

// Close closes the inotify instance, removing all its watches. Close is
// idempotent.
func (i *Instance) Close() error {
	if i.fd < 0 {
		return nil
	}
	fd := i.fd
	i.fd = -1
	return syscall.Close(fd)
}

// dupNear dups fd to the lowest free number >= 10 with close-on-exec set,
// the near-fd convention for descriptors created by ops: the kernel scans,
// so 0-3 and runtime fds are avoided.
func dupNear(fd int) (int, int32) {
	nfd, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_DUPFD_CLOEXEC, 10)
	if errno != 0 {
		return -1, int32(errno)
	}
	return int(nfd), 0
}

// Server-side ops. They only use the payload, so the ServerConn parameter
// is unused, like core's ping handler.

// handleInotifyInit1 serves op 0x60: create an inotify instance and return
// it as a near fd with an SCM copy.
func handleInotifyInit1(_ *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	fd, err := syscall.InotifyInit1(int(binary.LittleEndian.Uint32(payload)))
	if err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	near, errno := dupNear(fd)
	syscall.Close(fd)
	if errno != 0 {
		return nil, nil, errno
	}
	return binary.LittleEndian.AppendUint32(nil, uint32(near)), []int{near}, 0
}

// handleInotifyAddWatch serves op 0x61: add a watch on path for the near
// fd, resolving the path in the server's working directory (the thread's
// cwd).
func handleInotifyAddWatch(_ *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) < 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	mask := binary.LittleEndian.Uint32(payload[4:8])
	wd, err := syscall.InotifyAddWatch(near, string(payload[8:]), mask)
	if err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return binary.LittleEndian.AppendUint32(nil, uint32(int32(wd))), nil, 0
}

// handleInotifyRmWatch serves op 0x62.
func handleInotifyRmWatch(_ *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	wd := binary.LittleEndian.Uint32(payload[4:8])
	if _, err := syscall.InotifyRmWatch(near, wd); err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return nil, nil, 0
}
