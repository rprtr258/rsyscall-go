package user

import (
	"syscall"
	"unsafe"
)

// execBuffers holds the pre-built argv/envp pointer arrays for the forked
// child's execve. Building them in the server, before the fork, keeps the
// child free of allocation: a forked Go child runs on one thread with no
// runtime services, so even the small allocations syscall.Exec would make
// are off-limits.
type execBuffers struct {
	exePath *byte
	argv    []*byte
	envp    []*byte
}

// newExecBuffers builds the NUL-terminated strings and their pointer
// arrays. The buffers are passed to the child through the fork's
// copy-on-write address space, so they are valid there without work.
func newExecBuffers(exe string, env []string) *execBuffers {
	b := &execBuffers{exePath: cString(exe)}
	b.argv = append(b.argv, cString(exe), nil)
	for _, e := range env {
		b.envp = append(b.envp, cString(e))
	}
	b.envp = append(b.envp, nil)
	return b
}

func cString(s string) *byte {
	buf := make([]byte, len(s)+1)
	copy(buf, s)
	return &buf[0]
}

func (b *execBuffers) pathPtr() uintptr { return uintptr(unsafe.Pointer(b.exePath)) }

func (b *execBuffers) argvPtr() uintptr { return uintptr(unsafe.Pointer(&b.argv[0])) }

func (b *execBuffers) envpPtr() uintptr { return uintptr(unsafe.Pointer(&b.envp[0])) }

// setFD sets the F_SETFD flag word of fd: FD_CLOEXEC to set close-on-exec,
// 0 to clear it before an exec must keep the fd alive.
func setFD(fd int, flags int) error {
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, uintptr(flags))
	if errno != 0 {
		return errno
	}
	return nil
}

// dupFD dups fd to the lowest free number >= min, with close-on-exec set.
func dupFD(fd int, min int) (int, syscall.Errno) {
	newfd, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_DUPFD_CLOEXEC, uintptr(min))
	if errno != 0 {
		return -1, errno
	}
	return int(newfd), 0
}

// assert the bridge surface this package's client side needs; a compile-
// time check keeps accidental drift in the core exports visible here.
