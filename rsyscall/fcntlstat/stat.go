package fcntlstat

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"

	"integration/rsyscall"
)

// StatResult is the information from fstat(2)/fstatat(2). Mode carries the
// full st_mode: file type bits plus permission bits (see the mode
// helpers).
type StatResult struct {
	Dev     uint64
	Ino     uint64
	Nlink   uint64
	Mode    uint32
	Uid     uint32
	Gid     uint32
	Rdev    uint64
	Size    int64
	Blksize int64
	Blocks  int64
	Atim    syscall.Timespec
	Mtim    syscall.Timespec
	Ctim    syscall.Timespec
}

// statWireSize is the size of StatResult's wire format: three u64s, three
// u32s, three more u64s (rdev, size, blksize, blocks), then three i64
// pairs for the timestamps. Marshal and Unmarshal carry no Size() method,
// which would collide with the Size field, so the result does not claim
// structs.Serializable.
const statWireSize = 8 + 8 + 8 + 4 + 4 + 4 + 8 + 8 + 8 + 8 + 3*16

// Marshal serializes the result to its wire format, all fields
// little-endian in struct order.
func (s StatResult) Marshal() []byte {
	b := make([]byte, statWireSize)
	binary.LittleEndian.PutUint64(b[0:8], s.Dev)
	binary.LittleEndian.PutUint64(b[8:16], s.Ino)
	binary.LittleEndian.PutUint64(b[16:24], s.Nlink)
	binary.LittleEndian.PutUint32(b[24:28], s.Mode)
	binary.LittleEndian.PutUint32(b[28:32], s.Uid)
	binary.LittleEndian.PutUint32(b[32:36], s.Gid)
	binary.LittleEndian.PutUint64(b[36:44], s.Rdev)
	binary.LittleEndian.PutUint64(b[44:52], uint64(s.Size))
	binary.LittleEndian.PutUint64(b[52:60], uint64(s.Blksize))
	binary.LittleEndian.PutUint64(b[60:68], uint64(s.Blocks))
	binary.LittleEndian.PutUint64(b[68:76], uint64(s.Atim.Sec))
	binary.LittleEndian.PutUint64(b[76:84], uint64(s.Atim.Nsec))
	binary.LittleEndian.PutUint64(b[84:92], uint64(s.Mtim.Sec))
	binary.LittleEndian.PutUint64(b[92:100], uint64(s.Mtim.Nsec))
	binary.LittleEndian.PutUint64(b[100:108], uint64(s.Ctim.Sec))
	binary.LittleEndian.PutUint64(b[108:116], uint64(s.Ctim.Nsec))
	return b
}

// Unmarshal parses the leading bytes of b as a serialized StatResult.
func (s *StatResult) Unmarshal(b []byte) error {
	if len(b) < statWireSize {
		return fmt.Errorf("fcntlstat: StatResult needs %d bytes, got %d", statWireSize, len(b))
	}
	s.Dev = binary.LittleEndian.Uint64(b[0:8])
	s.Ino = binary.LittleEndian.Uint64(b[8:16])
	s.Nlink = binary.LittleEndian.Uint64(b[16:24])
	s.Mode = binary.LittleEndian.Uint32(b[24:28])
	s.Uid = binary.LittleEndian.Uint32(b[28:32])
	s.Gid = binary.LittleEndian.Uint32(b[32:36])
	s.Rdev = binary.LittleEndian.Uint64(b[36:44])
	s.Size = int64(binary.LittleEndian.Uint64(b[44:52]))
	s.Blksize = int64(binary.LittleEndian.Uint64(b[52:60]))
	s.Blocks = int64(binary.LittleEndian.Uint64(b[60:68]))
	s.Atim = timespecOf(b[68:84])
	s.Mtim = timespecOf(b[84:100])
	s.Ctim = timespecOf(b[100:116])
	return nil
}

// timespecOf parses a serialized (Sec, Nsec) i64 pair.
func timespecOf(b []byte) syscall.Timespec {
	return syscall.Timespec{
		Sec:  int64(binary.LittleEndian.Uint64(b[0:8])),
		Nsec: int64(binary.LittleEndian.Uint64(b[8:16])),
	}
}

// IsDir reports whether the file is a directory.
func (s StatResult) IsDir() bool { return s.Mode&syscall.S_IFMT == syscall.S_IFDIR }

// IsRegular reports whether the file is a regular file.
func (s StatResult) IsRegular() bool { return s.Mode&syscall.S_IFMT == syscall.S_IFREG }

// IsCharDevice reports whether the file is a character device.
func (s StatResult) IsCharDevice() bool { return s.Mode&syscall.S_IFMT == syscall.S_IFCHR }

// IsBlockDevice reports whether the file is a block device.
func (s StatResult) IsBlockDevice() bool { return s.Mode&syscall.S_IFMT == syscall.S_IFBLK }

// IsFIFO reports whether the file is a FIFO.
func (s StatResult) IsFIFO() bool { return s.Mode&syscall.S_IFMT == syscall.S_IFIFO }

// IsSocket reports whether the file is a socket.
func (s StatResult) IsSocket() bool { return s.Mode&syscall.S_IFMT == syscall.S_IFSOCK }

// IsSymlink reports whether the file is a symbolic link.
func (s StatResult) IsSymlink() bool { return s.Mode&syscall.S_IFMT == syscall.S_IFLNK }

// Perm returns the permission bits of st_mode.
func (s StatResult) Perm() uint32 { return s.Mode & 0o777 }

// StatFlags are the fstatat flag bits.
type StatFlags uint32

const (
	// AT_SYMLINK_NOFOLLOW stats the link itself instead of its target.
	AT_SYMLINK_NOFOLLOW StatFlags = 0x100
	// AT_EMPTY_PATH (with an empty path) stats the dirfd; fstat covers
	// the ordinary file case, so this is here for completeness.
	AT_EMPTY_PATH StatFlags = 0x1000
)

// atFdcwd is AT_FDCWD: fstatat resolves relative paths against the
// thread's working directory. Linux ABI value, not in the syscall package.
const atFdcwd = -100

// Fstat returns information about the file the fd refers to, running in
// the fd's owning task's context.
func Fstat(fd *rsyscall.FileDescriptor) (StatResult, error) {
	task, near, err := fdTask(fd)
	if err != nil {
		return StatResult{}, err
	}
	if task == nil {
		st, err := fstatRaw(near)
		if err != nil {
			return StatResult{}, err
		}
		return statOf(st), nil
	}
	body, _, err := task.Call(OpFstat, u32le(uint32(near)), nil)
	if err != nil {
		return StatResult{}, err
	}
	return parseStatReply(body)
}

// Fstatat returns information about path in the thread's context,
// resolving relative paths against the thread's working directory.
func Fstatat(t *rsyscall.Thread, path rsyscall.Path, flags StatFlags) (StatResult, error) {
	if t == rsyscall.LocalThread {
		st, err := fstatatRaw(atFdcwd, string(path), int(flags))
		if err != nil {
			return StatResult{}, err
		}
		return statOf(st), nil
	}
	payload := append([]byte(path), 0)
	payload = binary.LittleEndian.AppendUint32(payload, uint32(flags))
	if len(payload) > maxPathPayload {
		return StatResult{}, fmt.Errorf("fcntlstat: fstatat path %q too long", path)
	}
	body, _, err := t.Call(OpFstatat, payload, nil)
	if err != nil {
		return StatResult{}, err
	}
	return parseStatReply(body)
}

// Stat returns information about path, following symlinks.
func Stat(t *rsyscall.Thread, path rsyscall.Path) (StatResult, error) {
	return Fstatat(t, path, 0)
}

// Lstat returns information about path, not following a final symlink.
func Lstat(t *rsyscall.Thread, path rsyscall.Path) (StatResult, error) {
	return Fstatat(t, path, AT_SYMLINK_NOFOLLOW)
}

// maxPathPayload bounds a fstatat request payload: path bytes, NUL, and
// the flags word.
const maxPathPayload = 0xFFFF - 8

// parseStatReply decodes a fstat/fstatat reply body, rejecting short
// bodies so a protocol bug surfaces instead of returning a zero stat.
func parseStatReply(body []byte) (StatResult, error) {
	var s StatResult
	if err := s.Unmarshal(body); err != nil {
		return StatResult{}, fmt.Errorf("fcntlstat: stat reply: %w", err)
	}
	return s, nil
}

// statOf converts the syscall's stat layout to StatResult.
func statOf(st syscall.Stat_t) StatResult {
	return StatResult{
		Dev:     st.Dev,
		Ino:     st.Ino,
		Nlink:   st.Nlink,
		Mode:    st.Mode,
		Uid:     st.Uid,
		Gid:     st.Gid,
		Rdev:    st.Rdev,
		Size:    st.Size,
		Blksize: st.Blksize,
		Blocks:  st.Blocks,
		Atim:    st.Atim,
		Mtim:    st.Mtim,
		Ctim:    st.Ctim,
	}
}

// u32le encodes one little-endian uint32 payload field.
func u32le(n uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], n)
	return b[:]
}

// fstatRaw runs fstat(2) directly in this process.
func fstatRaw(fd int) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	err := syscall.Fstat(fd, &st)
	return st, err
}

// fstatatRaw runs fstatat(2) directly in this process; the syscall
// package does not wrap fstatat, so it goes through SYS_NEWFSTATAT.
func fstatatRaw(dirfd int, path string, flags int) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return st, err
	}
	_, _, errno := syscall.Syscall6(syscall.SYS_NEWFSTATAT,
		uintptr(int32(dirfd)), uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&st)), uintptr(int32(flags)), 0, 0)
	if errno != 0 {
		return st, errno
	}
	return st, nil
}

// handleFstat serves op 0x23: fstat(2) on the near fd.
func handleFstat(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	closeStrayFds(fdArgs)
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	st, err := fstatRaw(near)
	if err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return statOf(st).Marshal(), nil, 0
}

// handleFstatat serves op 0x24: fstatat(AT_FDCWD, path, flags) in the
// server's context, whose cwd is the thread's working directory.
func handleFstatat(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	closeStrayFds(fdArgs)
	path, rest, err := splitNulPath(payload)
	if err != nil {
		return nil, nil, int32(syscall.EINVAL)
	}
	if len(rest) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	flags := int(int32(binary.LittleEndian.Uint32(rest[0:4])))
	st, err := fstatatRaw(atFdcwd, path, flags)
	if err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return statOf(st).Marshal(), nil, 0
}

// splitNulPath splits the leading NUL-terminated string off the head of
// payload.
func splitNulPath(payload []byte) (string, []byte, error) {
	for i, b := range payload {
		if b == 0 {
			return string(payload[:i]), payload[i+1:], nil
		}
	}
	return "", nil, syscall.EINVAL
}
