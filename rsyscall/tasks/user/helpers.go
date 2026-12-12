package user

import (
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
