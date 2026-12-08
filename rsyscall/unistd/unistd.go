package unistd

import (
	"encoding/binary"
	"errors"
	"runtime"
	"syscall"
	"unsafe"

	"integration/rsyscall"
)

// Op numbers owned by unistd, registry and the package
// comment on the three displaced numbers.
const (
	opOpen      byte = 0x10
	opOpenat    byte = 0x11
	opRead      byte = 0x12
	opWrite     byte = 0x13
	opLseek     byte = 0x14
	opClose     byte = 0x15
	opDup2      byte = 0x16
	opDup3      byte = 0x17
	opReadv     byte = 0x18
	opWritev    byte = 0x19
	opPipe2     byte = 0x1A
	opFsync     byte = 0x1B
	opFtruncate byte = 0x1C
	opGetrandom byte = 0x1D
	opGetdents  byte = 0x1E
	opFaccessat byte = 0x1F
)

// Wire limits, mirroring the protocol: the largest request payload is the
// u16 payload_len field, and the largest reply body is that field minus
// its own two bytes. Reads and writes chunk at these sizes.
const (
	maxReadChunk  = 0xFFFF - 2
	maxWriteChunk = 0xFFFF - 4
)

// init registers the unistd ops. Every process importing this package —
// including the re-exec'd server processes, which run all package inits
// before serving — dispatches them.
func init() {
	rsyscall.RegisterOp(opOpen, "open", handleOpen)
	rsyscall.RegisterOp(opOpenat, "openat", handleOpenat)
	rsyscall.RegisterOp(opRead, "read", handleRead)
	rsyscall.RegisterOp(opWrite, "write", handleWrite)
	rsyscall.RegisterOp(opLseek, "lseek", handleLseek)
	rsyscall.RegisterOp(opClose, "close", handleClose)
	rsyscall.RegisterOp(opDup2, "dup2", handleDup2)
	rsyscall.RegisterOp(opDup3, "dup3", handleDup3)
	rsyscall.RegisterOp(opReadv, "readv", handleReadv)
	rsyscall.RegisterOp(opWritev, "writev", handleWritev)
	rsyscall.RegisterOp(opPipe2, "pipe2", handlePipe2)
	rsyscall.RegisterOp(opFsync, "fsync", handleFsync)
	rsyscall.RegisterOp(opFtruncate, "ftruncate", handleFtruncate)
	rsyscall.RegisterOp(opGetrandom, "getrandom", handleGetrandom)
	rsyscall.RegisterOp(opGetdents, "getdents64", handleGetdents64)
	rsyscall.RegisterOp(opFaccessat, "faccessat", handleFaccessat)
}

// malformed is the error for a reply that does not carry the payload its
// op promised.
var malformed = errors.New("rsyscall/unistd: op returned a malformed reply")

// u32 appends n as a little-endian uint32 payload.
func u32(n uint32) []byte {
	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, n)
	return out
}

// u32le reads a little-endian uint32 from the head of b.
func u32le(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }

// nextNul parses one NUL-terminated string from the head of buf and
// returns it with the remainder.
func nextNul(buf []byte) (string, []byte, bool) {
	for i, b := range buf {
		if b == 0 {
			return string(buf[:i]), buf[i+1:], true
		}
	}
	return "", nil, false
}

// nearFD dups a just-created fd to a fresh number >= 10 with close-on-exec
// set, matching the protocol's near-fd convention (near fds live at >= 10,
// so they stay clear of the server's runtime fds and of exec's target
// slots 3,4,5), and closes the original.
func nearFD(fd int) (int, int32) {
	newfd, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_DUPFD_CLOEXEC, 10)
	if errno != 0 {
		syscall.Close(fd)
		return -1, int32(errno)
	}
	syscall.Close(fd)
	return int(newfd), 0
}

// direntBuf returns a buffer aligned for linux_dirent64's u64 fields,
// backed by a uint64 slice so the kernel's alignment requirement holds.
func direntBuf(size int) []byte {
	backing := make([]uint64, (size+7)/8)
	return unsafe.Slice((*byte)(unsafe.Pointer(&backing[0])), size)
}

// sysGetrandomNumbers holds the getrandom(2) syscall number per
// architecture; the stdlib syscall package does not export it. Architectures
// absent from the table report ENOSYS rather than guessing a number.
var sysGetrandomNumbers = map[string]uintptr{
	"amd64":   318,
	"386":     355,
	"arm":     384,
	"arm64":   278,
	"riscv64": 278,
	"loong64": 278,
	"ppc64":   359,
	"ppc64le": 359,
	"s390x":   349,
}

// getrandomRaw runs one getrandom(2), returning the bytes written.
func getrandomRaw(buf []byte, flags uint32) (int, syscall.Errno) {
	num, ok := sysGetrandomNumbers[runtime.GOARCH]
	if !ok {
		return 0, syscall.ENOSYS
	}
	n, _, errno := syscall.Syscall(num, uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)), uintptr(flags))
	return int(n), errno
}
