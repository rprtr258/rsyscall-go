package persistent

import (
	"encoding/binary"
	"syscall"

	"integration/rsyscall"
)

// Shared wire plumbing for the persistent protocol: the framing constants
// and helpers both the client roundtrip and the serving loop use, with the
// same semantics as core's protocol.

// arenaChunkSize is the size of one mmap'd arena chunk.
const arenaChunkSize = 1 << 20

// cmsgSpaceMax sizes the oob control buffer for receiving rights: rights
// arrive with the first byte of a message, so the first recvmsg must always
// have room for the largest legal SCM_RIGHTS message or excess fds are
// truncated away and lost.
var cmsgSpaceMax = syscall.CmsgSpace(4 * rsyscall.SCMMaxFd)

// buildRequest assembles one request: op, fdcount, payload length, payload.
func buildRequest(op byte, fdcount int, payload []byte) []byte {
	buf := make([]byte, 4, 4+len(payload))
	buf[0] = op
	buf[1] = byte(fdcount)
	binary.LittleEndian.PutUint16(buf[2:4], uint16(len(payload)))
	return append(buf, payload...)
}

// setCloexec sets the close-on-exec flag on fd.
func setCloexec(fd int) error {
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, syscall.FD_CLOEXEC)
	if errno != 0 {
		return errno
	}
	return nil
}

// dupFD dups fd to the lowest free number >= min, with close-on-exec set.
// The kernel does the scanning, so the result avoids 0-3 and runtime fds
// when min is 10.
func dupFD(fd int, min int) (int, syscall.Errno) {
	newfd, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_DUPFD_CLOEXEC, uintptr(min))
	if errno != 0 {
		return -1, errno
	}
	return int(newfd), 0
}

// u32le encodes n as a little-endian u32 payload.
func u32le(n int) []byte {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], uint32(n))
	return buf[:]
}
