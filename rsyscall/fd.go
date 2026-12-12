package rsyscall

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"syscall"
)

// ErrClosedHandle is returned by any use of a FileDescriptor after Close.
var ErrClosedHandle = errors.New("rsyscall: file descriptor handle is closed")

// FileDescriptor is a handle on a file descriptor that lives in a task:
// syscalls on it execute in fd.task's context, a local fd directly in this
// process and a remote fd via a wire op carrying its near number.
//
// The fd is physically owned by task: near is its number there. For fds
// created by an op in a remote thread, local is the SCM_RIGHTS copy this
// process received, used for retransmitting the fd into other tasks; for
// local fds, local is the fd itself. A handle from InheritFD has no local
// copy yet (local = -1) until the first Dup or MoveTo fetches one.
type FileDescriptor struct {
	task   *Thread // owning task; nil means this process
	near   int
	local  int
	closed bool
}

// InheritFD wraps a near fd of the task into a handle: the fd number must
// be valid in the task's context, such as one the task started with. The
// descriptor is not validated; using the handle surfaces any error.
//
// Inherited handles are the task's own descriptors (stdin, its command
// channel): they live as long as the task does, so dropping the handle
// neither closes nor frees anything — unlike handles made by NewFD, which
// the garbage collector closes as unwanted.
func (t *Thread) InheritFD(near int) *FileDescriptor {
	if t.IsLocal() {
		return &FileDescriptor{near: near, local: near}
	}
	return &FileDescriptor{task: t, near: near, local: -1}
}

// isLocal reports whether the fd lives in this process.
func (fd *FileDescriptor) isLocal() bool { return fd.task == nil }

// checkOpen fails the use of a closed handle.
func (fd *FileDescriptor) checkOpen() error {
	if fd.closed {
		return ErrClosedHandle
	}
	return nil
}

// Task returns the thread whose context the descriptor lives in; nil means
// this process.
func (fd *FileDescriptor) Task() *Thread { return fd.task }

// IsLocal reports whether the descriptor lives in this process.
func (fd *FileDescriptor) IsLocal() bool { return fd.isLocal() }

// Near returns the descriptor's number valid in its owning task; a closed
// handle reports ErrClosedHandle.
func (fd *FileDescriptor) Near() (int, error) {
	if err := fd.checkOpen(); err != nil {
		return -1, err
	}
	return fd.near, nil
}

// LocalFD returns the number by which the descriptor is transmitted into
// other tasks from this process: the fd itself for a local handle, or the
// SCM copy fetched from the owning task otherwise. A closed handle reports
// ErrClosedHandle.
func (fd *FileDescriptor) LocalFD() (int, error) {
	if err := fd.checkOpen(); err != nil {
		return -1, err
	}
	if fd.local >= 0 {
		return fd.local, nil
	}
	return fd.scmFD()
}

// Location returns where the descriptor lives: the owning task (nil for a
// descriptor of this process) and the number it has there — exactly what a
// domain op needs to address the fd, "syscalls on an fd
// execute in fd.task's context". A closed handle returns ErrClosedHandle.
func (fd *FileDescriptor) Location() (task *Thread, near int, err error) {
	if err := fd.checkOpen(); err != nil {
		return nil, -1, err
	}
	return fd.task, fd.near, nil
}

// NewFD wraps (task, near, local) numbers into a descriptor handle: near
// is the number valid in task's context, local the parent-side SCM copy (-1
// if none). Domain packages use it to turn an op's returned near number and
// SCM copy into a handle; see rsyscall/socket for the pattern.
//
// The handle is unwanted: if the program drops it without Close, the
// garbage collector closes the descriptor and warns — full handle GC,
// like the original's UnwantedFD __del__. Inherited handles (InheritFD)
// carry no finalizer: the task owns them.
func NewFD(task *Thread, near, local int) *FileDescriptor {
	if task == nil && local < 0 {
		local = near
	}
	fd := &FileDescriptor{task: task, near: near, local: local}
	runtime.SetFinalizer(fd, func(fd *FileDescriptor) {
		if fd.closed {
			return
		}
		taskName := "this process"
		if fd.task != nil {
			taskName = fmt.Sprintf("thread %p", fd.task)
		}
		fmt.Fprintf(leakLog, "rsyscall: leaked FileDescriptor %d in %s reclaimed by GC; closing\n", fd.near, taskName)
		_ = fd.Close()
	})
	return fd
}

// leakLog receives the full-handle-GC leak warnings. Stderr by default;
// tests redirect it to keep output clean.
var leakLog io.Writer = os.Stderr

// scmFD returns a parent-side fd number for the descriptor, fetching an SCM
// copy from the owning task first if the handle has none.
func (fd *FileDescriptor) scmFD() (int, error) {
	if err := fd.ensureLocal(); err != nil {
		return -1, err
	}
	return fd.local, nil
}

// Dup duplicates the descriptor in its owning task and returns a handle on
// the duplicate: remote tasks dup the near fd over the wire and send back a
// copy, local tasks dup directly.
func (fd *FileDescriptor) Dup() (*FileDescriptor, error) {
	if err := fd.checkOpen(); err != nil {
		return nil, err
	}
	if fd.isLocal() {
		nfd, errno := DupFD(fd.near, 3)
		if errno != 0 {
			return nil, errno
		}
		return &FileDescriptor{near: nfd, local: nfd}, nil
	}
	body, retFds, err := fd.task.call(opFdDup, u32le(fd.near), nil)
	if err != nil {
		return nil, err
	}
	if len(body) < 4 || len(retFds) != 1 {
		return nil, fmt.Errorf("rsyscall: fd-dup returned malformed reply")
	}
	return &FileDescriptor{task: fd.task, near: int(binary.LittleEndian.Uint32(body)), local: retFds[0]}, nil
}

// Close closes the descriptor in its owning task and releases the handle's
// local copy. Close is idempotent; any later use of the handle returns
// ErrClosedHandle.
func (fd *FileDescriptor) Close() error {
	if fd.closed {
		return nil
	}
	fd.closed = true
	var err error
	if fd.isLocal() {
		err = syscall.Close(fd.near)
	} else {
		_, _, err = fd.task.call(opFdClose, u32le(fd.near), nil)
		if fd.local >= 0 {
			if cerr := syscall.Close(fd.local); err == nil {
				err = cerr
			}
		}
	}
	fd.near, fd.local = -1, -1
	return err
}

// closeNearOnly closes the near fd in the owning task without closing the
// handle, used when the handle is being re-pointed rather than disposed.
func (fd *FileDescriptor) closeNearOnly() error {
	if fd.isLocal() {
		return syscall.Close(fd.near)
	}
	_, _, err := fd.task.call(opFdClose, u32le(fd.near), nil)
	return err
}

// MoveTo moves the descriptor to task t: the fd ends up living in t, the
// old task no longer has it, and the returned handle (also usable via fd)
// addresses it there. If the handle has no local copy yet, one is fetched
// first so the descriptor can be transmitted into t.
func (fd *FileDescriptor) MoveTo(t *Thread) (*FileDescriptor, error) {
	if err := fd.checkOpen(); err != nil {
		return nil, err
	}
	if t == nil {
		return nil, errors.New("rsyscall: MoveTo requires a thread")
	}
	if (fd.isLocal() && t.IsLocal()) || fd.task == t {
		return fd, nil
	}
	if fd.isLocal() {
		// This process -> t: transmit the descriptor and close the
		// original. The local copy dies with the move and is fetched
		// again by the first Dup on the new handle.
		near, err := t.installFD(fd.near)
		if err != nil {
			return nil, err
		}
		syscall.Close(fd.near)
		return &FileDescriptor{task: t, near: near, local: -1}, nil
	}
	if t.IsLocal() {
		// t -> this process: the parent must hold the descriptor, so
		// fetch an SCM copy if the handle has none.
		if fd.local < 0 {
			dup, err := fd.Dup()
			if err != nil {
				return nil, err
			}
			fd.closeNearOnly()
			dup.closeNearOnly()
			return &FileDescriptor{near: dup.local, local: dup.local}, nil
		}
		fd.closeNearOnly()
		return &FileDescriptor{near: fd.local, local: fd.local}, nil
	}
	// Remote -> remote: ensure a local copy exists, install it in t, and
	// close the descriptor in the old task.
	if err := fd.ensureLocal(); err != nil {
		return nil, err
	}
	near, err := t.installFD(fd.local)
	if err != nil {
		return nil, err
	}
	fd.closeNearOnly()
	return &FileDescriptor{task: t, near: near, local: fd.local}, nil
}

// ensureLocal fetches an SCM copy if the handle has none, re-pointing the
// handle at the duplicate so its near number and local copy stay in sync.
func (fd *FileDescriptor) ensureLocal() error {
	if err := fd.checkOpen(); err != nil {
		return err
	}
	if fd.local >= 0 {
		return nil
	}
	dup, err := fd.Dup()
	if err != nil {
		return err
	}
	if err := fd.closeNearOnly(); err != nil {
		fd.near, fd.local = dup.near, dup.local
		return err
	}
	fd.near, fd.local = dup.near, dup.local
	return nil
}

// installFD transmits a parent-side fd into the task, registering it as a
// near fd there, and returns its near number.
func (t *Thread) installFD(parentFD int) (int, error) {
	body, _, err := t.call(opFdInstall, nil, []int{parentFD})
	if err != nil {
		return -1, err
	}
	if len(body) < 4 {
		return -1, errors.New("rsyscall: fd-install returned malformed reply")
	}
	return int(binary.LittleEndian.Uint32(body)), nil
}

// u32le encodes n as a little-endian uint32 payload.
func u32le(n int) []byte {
	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, uint32(n))
	return out
}
