package unistd

import (
	"encoding/binary"
	"fmt"
	"syscall"

	"integration/rsyscall"
)

// openat/faccessat dirfd and flag constants (fcntl.h).
const (
	atFDCWD             = -100   // dirfd: interpret path relative to the cwd
	AT_SYMLINK_NOFOLLOW = 0x100  // faccessat: do not follow symlinks
	AT_EACCESS          = 0x200  // faccessat: use effective ids for the check
	AT_EMPTY_PATH       = 0x1000 // faccessat: dirfd itself, path may be empty
)

// access(2) mode bits for Faccessat.
const (
	F_OK = 0 // existence
	X_OK = 1 // execute permission
	W_OK = 2 // write permission
	R_OK = 4 // read permission
)

// getrandom(2) flags.
const (
	GRND_NONBLOCK = 0x1 // fail with EAGAIN instead of blocking on entropy
	GRND_RANDOM   = 0x2 // draw from the pool normally reserved for /dev/random
	GRND_INSECURE = 0x4 // seedless randomness for uninitialized use
)

// dirent d_type values from linux_dirent64.
const (
	DT_UNKNOWN = 0
	DT_FIFO    = 1
	DT_CHR     = 2
	DT_DIR     = 4
	DT_BLK     = 6
	DT_REG     = 8
	DT_LNK     = 10
	DT_SOCK    = 12
)

// DirEntry is one linux_dirent64 entry as reported by ListDir. Type is a
// DT_* value; Name carries no path components.
type DirEntry struct {
	Ino  uint64
	Off  int64
	Type uint8
	Name string
}

// Getrandom fills buf with random bytes drawn in the thread's context and
// returns the number of bytes written. Requests past the wire's per-op
// body limit run as sequential getrandom ops.
func Getrandom(t *rsyscall.Thread, buf []byte, flags int) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	if t == rsyscall.LocalThread {
		n, errno := getrandomRaw(buf, uint32(flags))
		if errno != 0 {
			return 0, errno
		}
		return n, nil
	}
	total := 0
	for total < len(buf) {
		chunk := len(buf) - total
		if chunk > maxReadChunk {
			chunk = maxReadChunk
		}
		payload := u32(uint32(chunk))
		payload = append(payload, u32(uint32(flags))...)
		body, _, err := t.Call(opGetrandom, payload, nil)
		if err != nil {
			return total, err
		}
		copy(buf[total:], body)
		total += len(body)
		if len(body) == 0 {
			break // kernel produced nothing further
		}
	}
	return total, nil
}

// Faccessat checks path's accessibility with mode (F_OK, R_OK, W_OK,
// X_OK) and flags relative to dirfd in the thread's context. A nil dirfd
// means AT_FDCWD: the thread's working directory.
func Faccessat(t *rsyscall.Thread, dirfd *FD, path rsyscall.Path, mode uint32, flags int) error {
	dirNear, err := dirfdNumber(t, dirfd)
	if err != nil {
		return err
	}
	if t == rsyscall.LocalThread {
		return syscall.Faccessat(dirNear, string(path), mode, flags)
	}
	payload := u32(uint32(dirNear))
	payload = append(payload, u32(mode)...)
	payload = append(payload, u32(uint32(flags))...)
	payload = append(payload, string(path)...)
	payload = append(payload, 0)
	_, _, werr := t.Call(opFaccessat, payload, nil)
	return werr
}

// Spit opens path in the thread's context, creating and truncating it with
// mode 0o644, writes content to it, and returns the open fd for further
// use or Close.
func Spit(t *rsyscall.Thread, path rsyscall.Path, content []byte) (*FD, error) {
	fd, err := Open(t, path, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_TRUNC, 0o644)
	if err != nil {
		return nil, fmt.Errorf("rsyscall/unistd: opening %s: %w", path, err)
	}
	if _, err := fd.Write(content); err != nil {
		fd.Close()
		return nil, fmt.Errorf("rsyscall/unistd: writing %s: %w", path, err)
	}
	return fd, nil
}

// ReadToEOF reads the fd until EOF and returns everything read. Reads run
// at the wire's per-op body limit.
func ReadToEOF(fd *FD) ([]byte, error) {
	var out []byte
	for {
		data, err := fd.Read(maxReadChunk)
		if err != nil {
			return out, err
		}
		if len(data) == 0 {
			return out, nil
		}
		out = append(out, data...)
	}
}

// direntHeader is the fixed part of linux_dirent64.
const direntHeader = 8 + 8 + 2 + 1 // d_ino, d_off, d_reclen, d_type

// ListDir reads the directory fd to exhaustion with getdents64 and returns
// its entries, including "." and ".." exactly as the kernel reports them.
func (fd *FD) ListDir() ([]DirEntry, error) {
	var out []DirEntry
	for {
		raw, err := fd.Getdents64(maxReadChunk)
		if err != nil {
			return nil, err
		}
		if len(raw) == 0 {
			return out, nil
		}
		entries, err := parseDirents(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, entries...)
	}
}

// parseDirents decodes the linux_dirent64 records in one getdents64 batch.
func parseDirents(raw []byte) ([]DirEntry, error) {
	var out []DirEntry
	for off := 0; off < len(raw); {
		if len(raw)-off < direntHeader+1 {
			return nil, malformed
		}
		reclen := int(binary.LittleEndian.Uint16(raw[off+16 : off+18]))
		if reclen < direntHeader+2 || off+reclen > len(raw) {
			return nil, malformed
		}
		name, _, ok := nextNul(raw[off+direntHeader : off+reclen])
		if !ok {
			return nil, malformed
		}
		out = append(out, DirEntry{
			Ino:  binary.LittleEndian.Uint64(raw[off : off+8]),
			Off:  int64(binary.LittleEndian.Uint64(raw[off+8 : off+16])),
			Type: raw[off+18],
			Name: name,
		})
		off += reclen
	}
	return out, nil
}
