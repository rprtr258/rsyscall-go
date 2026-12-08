package unistd

import (
	"encoding/binary"
	"errors"
	"syscall"
	"unsafe"

	"integration/rsyscall"
)

// FD is a handle on a file descriptor that lives in a thread: the ops on
// it execute in fd.t's context — a direct syscall for the local thread, a
// wire op carrying fd.near for a remote thread. The core FileDescriptor
// cannot be constructed or read from outside the core package, so the
// unistd ops track the near number here instead; Handle() bridges back to
// the core handle type for use with the rest of the module.
type FD struct {
	t      *rsyscall.Thread
	near   int
	closed bool
}

// Inherit returns a handle on a descriptor that already exists in the
// thread, such as one the thread started with (0, 1, 2 for stdio). The
// descriptor is not validated; using the handle surfaces any error.
func Inherit(t *rsyscall.Thread, near int) *FD {
	return &FD{t: t, near: near}
}

// Near returns the fd's number in its owning thread.
func (fd *FD) Near() int { return fd.near }

// Thread returns the thread the fd lives in.
func (fd *FD) Thread() *rsyscall.Thread { return fd.t }

// isLocal reports whether the fd lives in this process.
func (fd *FD) isLocal() bool { return fd.t == rsyscall.LocalThread }

// checkOpen fails the use of a closed handle.
func (fd *FD) checkOpen() error {
	if fd.closed {
		return rsyscall.ErrClosedHandle
	}
	return nil
}

// Handle returns a core FileDescriptor handle on the fd, for use with the
// core API and the rest of the module. The handle carries no parent-side
// copy yet; the first Dup or MoveTo on it fetches one. The handle stays
// valid until the descriptor is closed here or in its thread.
func (fd *FD) Handle() *rsyscall.FileDescriptor {
	return fd.t.InheritFD(fd.near)
}

// Close closes the descriptor in its owning thread and releases the
// handle. Close is idempotent; any later use returns ErrClosedHandle.
func (fd *FD) Close() error {
	if fd.closed {
		return nil
	}
	fd.closed = true
	var err error
	if fd.isLocal() {
		err = syscall.Close(fd.near)
	} else {
		_, _, err = fd.t.Call(opClose, u32(uint32(fd.near)), nil)
	}
	fd.near = -1
	return err
}

// Open opens path with flags and mode in the thread's context; the path
// resolves against the thread's working directory.
func Open(t *rsyscall.Thread, path rsyscall.Path, flags int, mode uint32) (*FD, error) {
	if t == rsyscall.LocalThread {
		nfd, err := syscall.Open(string(path), flags, mode)
		if err != nil {
			return nil, err
		}
		return &FD{t: t, near: nfd}, nil
	}
	payload := u32(uint32(flags))
	payload = append(payload, u32(mode)...)
	payload = append(payload, string(path)...)
	payload = append(payload, 0)
	body, _, err := t.Call(opOpen, payload, nil)
	if err != nil {
		return nil, err
	}
	if len(body) < 4 {
		return nil, malformed
	}
	return &FD{t: t, near: int(u32le(body))}, nil
}

// Openat opens path relative to dirfd with flags and mode in the thread's
// context. A nil dirfd means AT_FDCWD: the thread's working directory.
func Openat(t *rsyscall.Thread, dirfd *FD, path rsyscall.Path, flags int, mode uint32) (*FD, error) {
	dirNear, err := dirfdNumber(t, dirfd)
	if err != nil {
		return nil, err
	}
	if t == rsyscall.LocalThread {
		nfd, err := syscall.Openat(dirNear, string(path), flags, mode)
		if err != nil {
			return nil, err
		}
		return &FD{t: t, near: nfd}, nil
	}
	payload := u32(uint32(dirNear))
	payload = append(payload, u32(uint32(flags))...)
	payload = append(payload, u32(mode)...)
	payload = append(payload, string(path)...)
	payload = append(payload, 0)
	body, _, err := t.Call(opOpenat, payload, nil)
	if err != nil {
		return nil, err
	}
	if len(body) < 4 {
		return nil, malformed
	}
	return &FD{t: t, near: int(u32le(body))}, nil
}

// dirfdNumber resolves an optional dirfd handle to the dirfd argument the
// ops carry: AT_FDCWD when nil, the handle's near number otherwise, with
// the handle required to live in t.
func dirfdNumber(t *rsyscall.Thread, dirfd *FD) (int, error) {
	if dirfd == nil {
		return atFDCWD, nil
	}
	if err := dirfd.checkOpen(); err != nil {
		return 0, err
	}
	if dirfd.t != t {
		return 0, errors.New("rsyscall/unistd: dirfd belongs to another thread")
	}
	return dirfd.near, nil
}

// Read reads up to n bytes from the fd; fewer means the stream is at its
// end (zero bytes read is EOF). Reads past the wire's per-op body limit
// run as sequential read ops.
func (fd *FD) Read(n int) ([]byte, error) {
	if err := fd.checkOpen(); err != nil {
		return nil, err
	}
	if n < 0 {
		return nil, syscall.EINVAL
	}
	if fd.isLocal() {
		buf := make([]byte, n)
		m, err := syscall.Read(fd.near, buf)
		if err != nil {
			return nil, err
		}
		return buf[:m], nil
	}
	out := make([]byte, 0, n)
	for remaining := n; remaining > 0; {
		chunk := maxReadChunk
		if chunk > remaining {
			chunk = remaining
		}
		payload := u32(uint32(fd.near))
		payload = append(payload, u32(uint32(chunk))...)
		body, _, err := fd.t.Call(opRead, payload, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, body...)
		if len(body) < chunk {
			break // short read: EOF or stream boundary
		}
		remaining -= chunk
	}
	return out, nil
}

// Write writes data to the fd, returning the number of bytes written; a
// short write is reported by count alone, matching write(2). Writes past
// the wire's per-op payload limit run as sequential write ops.
func (fd *FD) Write(data []byte) (int, error) {
	if err := fd.checkOpen(); err != nil {
		return 0, err
	}
	if fd.isLocal() {
		return syscall.Write(fd.near, data)
	}
	total := 0
	for len(data) > 0 {
		chunk := maxWriteChunk
		if chunk > len(data) {
			chunk = len(data)
		}
		payload := u32(uint32(fd.near))
		payload = append(payload, data[:chunk]...)
		body, _, err := fd.t.Call(opWrite, payload, nil)
		if err != nil {
			return total, err
		}
		if len(body) < 4 {
			return total, malformed
		}
		written := int(u32le(body))
		total += written
		if written < chunk {
			break // partial write: report the count, caller retries
		}
		data = data[chunk:]
	}
	return total, nil
}

// Lseek repositions the fd and returns the new offset. whence is one of
// io.SeekStart, io.SeekCurrent, io.SeekEnd.
func (fd *FD) Lseek(offset int64, whence int) (int64, error) {
	if err := fd.checkOpen(); err != nil {
		return 0, err
	}
	if fd.isLocal() {
		return syscall.Seek(fd.near, offset, whence)
	}
	payload := u32(uint32(fd.near))
	payload = binary.LittleEndian.AppendUint64(payload, uint64(offset))
	payload = append(payload, u32(uint32(whence))...)
	body, _, err := fd.t.Call(opLseek, payload, nil)
	if err != nil {
		return 0, err
	}
	if len(body) < 8 {
		return 0, malformed
	}
	return int64(binary.LittleEndian.Uint64(body)), nil
}

// Dup2 duplicates the fd onto the number newfd in its thread, closing
// newfd first if it was open, and returns a handle on the duplicate. When
// oldfd equals newfd, dup2 is a validity check and the handle addresses
// the same fd.
func (fd *FD) Dup2(newfd int) (*FD, error) {
	if err := fd.checkOpen(); err != nil {
		return nil, err
	}
	if newfd < 0 {
		return nil, syscall.EINVAL
	}
	if fd.isLocal() {
		if err := dup2(fd.near, newfd); err != nil {
			return nil, err
		}
		return &FD{t: fd.t, near: newfd}, nil
	}
	payload := u32(uint32(fd.near))
	payload = append(payload, u32(uint32(newfd))...)
	if _, _, err := fd.t.Call(opDup2, payload, nil); err != nil {
		return nil, err
	}
	return &FD{t: fd.t, near: newfd}, nil
}

// Dup3 duplicates the fd onto the number newfd with flags (O_CLOEXEC) and
// returns a handle on the duplicate. Unlike Dup2 it rejects oldfd==newfd.
func (fd *FD) Dup3(newfd int, flags int) (*FD, error) {
	if err := fd.checkOpen(); err != nil {
		return nil, err
	}
	if newfd < 0 {
		return nil, syscall.EINVAL
	}
	if fd.isLocal() {
		if _, _, errno := syscall.Syscall(syscall.SYS_DUP3, uintptr(fd.near),
			uintptr(newfd), uintptr(flags)); errno != 0 {
			return nil, errno
		}
		return &FD{t: fd.t, near: newfd}, nil
	}
	payload := u32(uint32(fd.near))
	payload = append(payload, u32(uint32(newfd))...)
	payload = append(payload, u32(uint32(flags))...)
	if _, _, err := fd.t.Call(opDup3, payload, nil); err != nil {
		return nil, err
	}
	return &FD{t: fd.t, near: newfd}, nil
}

// Readv runs one readv(2) in the fd's thread, scattering what was read
// into iovs in order, and returns the number of bytes read. Data past the
// wire's per-op body limit runs as sequential readv ops.
func (fd *FD) Readv(iovs [][]byte) (int, error) {
	if err := fd.checkOpen(); err != nil {
		return 0, err
	}
	if fd.isLocal() {
		return readvLocal(fd.near, iovs)
	}
	total := 0
	i := 0
	for i < len(iovs) {
		var lens []uint32
		group := 0
		j := i
		for j < len(iovs) && group+len(iovs[j]) <= maxReadChunk && len(lens) < 1024 {
			lens = append(lens, uint32(len(iovs[j])))
			group += len(iovs[j])
			j++
		}
		if len(lens) == 0 {
			return total, syscall.EINVAL // one iov exceeds the per-op body
		}
		payload := u32(uint32(fd.near))
		payload = binary.LittleEndian.AppendUint16(payload, uint16(len(lens)))
		for _, l := range lens {
			payload = append(payload, u32(l)...)
		}
		body, _, err := fd.t.Call(opReadv, payload, nil)
		if err != nil {
			return total, err
		}
		total += scatter(body, iovs[i:j])
		if len(body) < group {
			break // short read: EOF or stream boundary
		}
		i = j
	}
	return total, nil
}

// scatter copies data into iovs in order and returns the total copied.
func scatter(data []byte, iovs [][]byte) int {
	n := 0
	for _, iov := range iovs {
		if len(data) == 0 {
			break
		}
		c := copy(iov, data)
		data = data[c:]
		n += c
	}
	return n
}

// readvLocal scatters one readv(2) into the caller's buffers.
func readvLocal(near int, iovs [][]byte) (int, error) {
	var compact [][]byte
	for _, iov := range iovs {
		if len(iov) > 0 {
			compact = append(compact, iov)
		}
	}
	if len(compact) == 0 {
		return 0, nil
	}
	n, errno := readvRaw(near, compact)
	if errno != 0 {
		return n, errno
	}
	return n, nil
}

// Writev runs one writev(2) gathering iovs in the fd's context and returns
// the number of bytes written; a short write is reported by count alone,
// matching writev(2). Data past the wire's per-op payload limit runs as
// sequential writev ops, stopping at the first partial write.
func (fd *FD) Writev(iovs [][]byte) (int, error) {
	if err := fd.checkOpen(); err != nil {
		return 0, err
	}
	if fd.isLocal() {
		return writevLocal(fd.near, iovs)
	}
	total := 0
	i := 0
	for i < len(iovs) {
		var lens []uint32
		var data []byte
		group := 0
		j := i
		for j < len(iovs) && len(lens) < 1024 && group+len(iovs[j]) <= maxWriteChunk {
			lens = append(lens, uint32(len(iovs[j])))
			data = append(data, iovs[j]...)
			group += len(iovs[j])
			j++
		}
		if len(lens) == 0 {
			return total, syscall.EINVAL // single iov exceeds the payload limit
		}
		payload := u32(uint32(fd.near))
		payload = binary.LittleEndian.AppendUint16(payload, uint16(len(lens)))
		for _, l := range lens {
			payload = append(payload, u32(l)...)
		}
		payload = append(payload, data...)
		body, _, err := fd.t.Call(opWritev, payload, nil)
		if err != nil {
			return total, err
		}
		if len(body) < 4 {
			return total, malformed
		}
		written := int(u32le(body))
		total += written
		if written < group {
			break // partial write: report the count, caller retries
		}
		i = j
	}
	return total, nil
}

// writevLocal gathers one writev(2) from the caller's buffers.
func writevLocal(near int, iovs [][]byte) (int, error) {
	var compact [][]byte
	for _, iov := range iovs {
		if len(iov) > 0 {
			compact = append(compact, iov)
		}
	}
	if len(compact) == 0 {
		return 0, nil
	}
	n, errno := writevRaw(near, compact)
	if errno != 0 {
		return n, errno
	}
	return n, nil
}

// PipePair is a pair of descriptors connected by a pipe.
type PipePair struct {
	Read  *FD
	Write *FD
}

// Pipe creates a pipe in the thread's context.
func Pipe(t *rsyscall.Thread) (*PipePair, error) { return Pipe2(t, 0) }

// Pipe2 creates a pipe in the thread's context with flags (O_NONBLOCK,
// O_CLOEXEC).
func Pipe2(t *rsyscall.Thread, flags int) (*PipePair, error) {
	if t == rsyscall.LocalThread {
		var fds [2]int
		if err := syscall.Pipe2(fds[:], flags); err != nil {
			return nil, err
		}
		return &PipePair{Read: &FD{t: t, near: fds[0]}, Write: &FD{t: t, near: fds[1]}}, nil
	}
	body, _, err := t.Call(opPipe2, u32(uint32(flags)), nil)
	if err != nil {
		return nil, err
	}
	if len(body) < 8 {
		return nil, malformed
	}
	return &PipePair{
		Read:  &FD{t: t, near: int(u32le(body[0:4]))},
		Write: &FD{t: t, near: int(u32le(body[4:8]))},
	}, nil
}

// Fsync flushes the fd's data to storage.
func (fd *FD) Fsync() error {
	if err := fd.checkOpen(); err != nil {
		return err
	}
	if fd.isLocal() {
		return syscall.Fsync(fd.near)
	}
	_, _, err := fd.t.Call(opFsync, u32(uint32(fd.near)), nil)
	return err
}

// Ftruncate shortens the fd's file to size bytes.
func (fd *FD) Ftruncate(size int64) error {
	if err := fd.checkOpen(); err != nil {
		return err
	}
	if fd.isLocal() {
		return syscall.Ftruncate(fd.near, size)
	}
	payload := u32(uint32(fd.near))
	payload = binary.LittleEndian.AppendUint64(payload, uint64(size))
	_, _, err := fd.t.Call(opFtruncate, payload, nil)
	return err
}

// Getdents64 reads one batch of raw linux_dirent64 entries from a
// directory fd into a freshly allocated buffer of up to count bytes;
// an empty result means the directory is exhausted. ListDir wraps this
// with entry parsing.
func (fd *FD) Getdents64(count int) ([]byte, error) {
	if err := fd.checkOpen(); err != nil {
		return nil, err
	}
	if count < 0 {
		return nil, syscall.EINVAL
	}
	if fd.isLocal() {
		buf := direntBuf(count)
		n, _, errno := syscall.Syscall(syscall.SYS_GETDENTS64, uintptr(fd.near),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if errno != 0 {
			return nil, errno
		}
		return buf[:n], nil
	}
	payload := u32(uint32(fd.near))
	payload = append(payload, u32(uint32(count))...)
	body, _, err := fd.t.Call(opGetdents, payload, nil)
	if err != nil {
		return nil, err
	}
	return body, nil
}
