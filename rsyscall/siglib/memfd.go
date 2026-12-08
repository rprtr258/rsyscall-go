package siglib

import (
	"encoding/binary"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"integration/rsyscall"
)

// Flags of memfd_create, per memfd_create(2).
const (
	MfdCloexec      = 0o1 // close-on-exec on the descriptor
	MfdAllowSealing = 0o2 // fcntl seals may be added to the memfd
)

// MemfdCreate creates an anonymous file in t's context that lives only in
// memory and returns a handle on it: like a tmpfs file — readable,
// writable, truncate-able, shared over SCM_RIGHTS — but always anonymous.
// The name shows up in /proc and helps debugging only. It ports rsyscall's
// linux.memfd MemfdCreate.
func MemfdCreate(t *rsyscall.Thread, name string, flags uint32) (*rsyscall.FileDescriptor, error) {
	if strings.IndexByte(name, 0) >= 0 {
		return nil, syscall.EINVAL
	}
	if localThread(t) {
		fd, errno := memfdCreate(name, flags)
		if errno != 0 {
			return nil, errno
		}
		return t.InheritFD(int(fd)), nil
	}
	payload := binary.LittleEndian.AppendUint32(nil, flags)
	payload = append(payload, name...)
	body, retFds, err := t.Call(opMemfdCreate, payload, nil)
	if err != nil {
		return nil, err
	}
	return createdFD(t, body, retFds)
}

// sysMemfdCreateNumbers holds the memfd_create(2) syscall number per
// architecture; the stdlib syscall package does not export it on every
// port. Architectures absent from the table report ENOSYS rather than
// guessing a number.
var sysMemfdCreateNumbers = map[string]uintptr{
	"amd64":    319,
	"386":      356,
	"arm":      385,
	"arm64":    279,
	"riscv64":  279,
	"loong64":  279,
	"ppc64":    360,
	"ppc64le":  360,
	"s390x":    350,
	"mips":     4354,
	"mipsle":   4354,
	"mips64":   5314,
	"mips64le": 5314,
}

// memfdCreate is the shared client and server path for MemfdCreate: the
// name travels as a NUL-terminated string.
func memfdCreate(name string, flags uint32) (uintptr, syscall.Errno) {
	num, ok := sysMemfdCreateNumbers[runtime.GOARCH]
	if !ok {
		return 0, syscall.ENOSYS
	}
	buf := make([]byte, len(name)+1)
	copy(buf, name)
	fd, _, errno := syscall.RawSyscall6(num, uintptr(unsafe.Pointer(&buf[0])), uintptr(flags), 0, 0, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return fd, 0
}

// handleMemfdCreate serves the memfd-create op: payload is the flags
// followed by the name; the reply is the near number and the SCM copy of
// the new descriptor.
func handleMemfdCreate(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) < 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	fd, errno := memfdCreate(string(payload[4:]), binary.LittleEndian.Uint32(payload[0:4]))
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	return binary.LittleEndian.AppendUint32(nil, uint32(fd)), []int{int(fd)}, 0
}
