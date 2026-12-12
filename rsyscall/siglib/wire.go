package siglib

import (
	"encoding/binary"
	"errors"
	"syscall"

	"integration/rsyscall"
)

// localThread reports whether t is the local thread (this process), whose
// syscalls run directly instead of over the wire.
func localThread(t *rsyscall.Thread) bool { return t == rsyscall.LocalThread }

// createdFD builds a handle on a descriptor an op created in t: the reply
// body carries the descriptor's near number in its task as the first u32
// LE, and the parent-side copy rides the reply via SCM_RIGHTS. The copy is
// closed here — a handle built with InheritFD fetches its own copy on its
// first Dup, MoveTo, or exec use — so every descriptor this package
// returns owns exactly one kernel descriptor in its task.
func createdFD(t *rsyscall.Thread, body []byte, retFds []int) (*rsyscall.FileDescriptor, error) {
	for _, fd := range retFds {
		syscall.Close(fd)
	}
	if len(body) < 4 {
		return nil, errors.New("siglib: op reply has no near number for the created descriptor")
	}
	return t.InheritFD(int(binary.LittleEndian.Uint32(body[0:4]))), nil
}
