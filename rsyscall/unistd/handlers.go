package unistd

import (
	"encoding/binary"
	"syscall"
	"unsafe"

	"integration/rsyscall"
)

// Server-side handlers for the unistd ops. Each handler runs its syscall
// directly in the server process, addresses fds by near number, and takes
// no fdArgs — any that arrive are closed so they never leak into the
// server's fd table.

// handleOpen opens path with flags and mode. Reply: the near fd.
func handleOpen(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	if len(payload) < 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	flags := u32le(payload[0:4])
	mode := u32le(payload[4:8])
	path, rest, ok := nextNul(payload[8:])
	if !ok || len(rest) != 0 {
		return nil, nil, int32(syscall.EINVAL)
	}
	fd, err := syscall.Open(path, int(flags), mode)
	if err != nil {
		return fail(err)
	}
	near, errno := nearFDImpl(fd)
	if errno != 0 {
		return nil, nil, errno
	}
	return u32(uint32(near)), nil, 0
}

// handleOpenat opens path relative to dirfd (AT_FDCWD for the thread's
// working directory) with flags and mode. Reply: the near fd.
func handleOpenat(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	if len(payload) < 12 {
		return nil, nil, int32(syscall.EINVAL)
	}
	dirfd := int32(u32le(payload[0:4]))
	flags := u32le(payload[4:8])
	mode := u32le(payload[8:12])
	path, rest, ok := nextNul(payload[12:])
	if !ok || len(rest) != 0 {
		return nil, nil, int32(syscall.EINVAL)
	}
	fd, err := syscall.Openat(int(dirfd), path, int(flags), mode)
	if err != nil {
		return fail(err)
	}
	near, errno := nearFDImpl(fd)
	if errno != 0 {
		return nil, nil, errno
	}
	return u32(uint32(near)), nil, 0
}

// handleRead reads up to count bytes from the near fd; the reply body is
// the data read. The client chunks reads at maxReadChunk, so larger counts
// are invalid.
func handleRead(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	if len(payload) != 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := u32le(payload[0:4])
	count := u32le(payload[4:8])
	if count > maxReadChunk {
		return nil, nil, int32(syscall.EINVAL)
	}
	buf := make([]byte, count)
	n, err := syscall.Read(int(near), buf)
	if err != nil {
		return fail(err)
	}
	return buf[:n], nil, 0
}

// handleWrite writes the payload data to the near fd. Reply: bytes written.
func handleWrite(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	if len(payload) < 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := u32le(payload[0:4])
	n, err := syscall.Write(int(near), payload[4:])
	if err != nil {
		return fail(err)
	}
	return u32(uint32(n)), nil, 0
}

// handleLseek repositions the near fd. Reply: the new offset.
func handleLseek(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	if len(payload) != 16 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := u32le(payload[0:4])
	offset := int64(binary.LittleEndian.Uint64(payload[4:12]))
	whence := u32le(payload[12:16])
	off, err := syscall.Seek(int(near), offset, int(whence))
	if err != nil {
		return fail(err)
	}
	return binary.LittleEndian.AppendUint64(nil, uint64(off)), nil, 0
}

// handleClose closes the near fd in the thread.
func handleClose(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	if err := syscall.Close(int(u32le(payload))); err != nil {
		return fail(err)
	}
	return nil, nil, 0
}

// handleDup2 duplicates oldfd onto newfd, closing newfd if it was open.
// Reply: newfd (dup2 reports oldfd==newfd as a validity check only).
func handleDup2(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	if len(payload) != 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	oldfd := int(u32le(payload[0:4]))
	newfd := int(u32le(payload[4:8]))
	if err := dup2(oldfd, newfd); err != nil {
		return fail(err)
	}
	return u32(uint32(newfd)), nil, 0
}

// dup2 performs dup2(2) portably: the stdlib wrapper is missing on
// arm64-style kernels whose syscall table has no dup2, and dup3 cannot
// express dup2's oldfd==newfd validity check (dup3 rejects it), so the
// oldfd==newfd case is answered with an F_GETFD probe.
func dup2(oldfd, newfd int) error {
	if oldfd == newfd {
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(oldfd), syscall.F_GETFD, 0); errno != 0 {
			return errno
		}
		return nil
	}
	_, _, errno := syscall.Syscall(syscall.SYS_DUP3, uintptr(oldfd), uintptr(newfd), 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// handleDup3 duplicates oldfd onto newfd with flags (O_CLOEXEC). Reply: newfd.
func handleDup3(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	if len(payload) != 12 {
		return nil, nil, int32(syscall.EINVAL)
	}
	oldfd := int(u32le(payload[0:4]))
	newfd := int(u32le(payload[4:8]))
	flags := u32le(payload[8:12])
	if _, _, errno := syscall.Syscall(syscall.SYS_DUP3, uintptr(oldfd), uintptr(newfd), uintptr(flags)); errno != 0 {
		return nil, nil, int32(errno)
	}
	return u32(uint32(newfd)), nil, 0
}

// iovecsFromLens carves data into iovecs of the given lengths.
func iovecsFromLens(lens []uint32, data []byte) [][]byte {
	bufs := make([][]byte, 0, len(lens))
	for _, l := range lens {
		bufs = append(bufs, data[:l])
		data = data[l:]
	}
	return bufs
}

// handleReadv runs one readv(2) over iovecs of the requested lengths; the
// reply body is the concatenated data as read.
func handleReadv(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	near, lens, _, err := parseIovHeader(payload)
	if err != 0 {
		return nil, nil, err
	}
	total := 0
	for _, l := range lens {
		total += int(l)
	}
	if total > maxReadChunk {
		return nil, nil, int32(syscall.EINVAL)
	}
	bufs := make([][]byte, len(lens))
	for i, l := range lens {
		bufs[i] = make([]byte, l)
	}
	n, errno := readvRaw(int(near), bufs)
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	out := make([]byte, 0, n)
	for _, buf := range bufs {
		if n <= 0 {
			break
		}
		if len(buf) > n {
			buf = buf[:n]
		}
		out = append(out, buf...)
		n -= len(buf)
	}
	return out, nil, 0
}

// handleWritev runs one writev(2) over iovecs of the requested lengths
// carved from the payload data. Reply: bytes written.
func handleWritev(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	near, lens, rest, err := parseIovHeader(payload)
	if err != 0 {
		return nil, nil, err
	}
	total := 0
	for _, l := range lens {
		total += int(l)
	}
	if total != len(rest) || total > maxWriteChunk {
		return nil, nil, int32(syscall.EINVAL)
	}
	n, errno := writevRaw(int(near), iovecsFromLens(lens, rest))
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	return u32(uint32(n)), nil, 0
}

// parseIovHeader reads the near fd, iovec count, and per-iovec lengths
// from the head of an iov op payload. readv returns the lengths only;
// writev also returns the data that follows them.
func parseIovHeader(payload []byte) (near uint32, lens []uint32, rest []byte, errno int32) {
	if len(payload) < 6 {
		return 0, nil, nil, int32(syscall.EINVAL)
	}
	near = u32le(payload[0:4])
	iovcnt := int(binary.LittleEndian.Uint16(payload[4:6]))
	if iovcnt > 1024 { // IOV_MAX
		return 0, nil, nil, int32(syscall.EINVAL)
	}
	if len(payload) < 6+4*iovcnt {
		return 0, nil, nil, int32(syscall.EINVAL)
	}
	lens = make([]uint32, iovcnt)
	for i := range lens {
		lens[i] = u32le(payload[6+4*i : 10+4*i])
	}
	return near, lens, payload[6+4*iovcnt:], 0
}

// readvRaw scatters one readv(2) into bufs; the stdlib has no wrapper.
func readvRaw(fd int, bufs [][]byte) (int, syscall.Errno) {
	iovecs := make([]syscall.Iovec, len(bufs))
	for i, buf := range bufs {
		iovecs[i] = syscall.Iovec{Base: &buf[0], Len: uint64(len(buf))}
	}
	n, _, errno := syscall.Syscall(syscall.SYS_READV, uintptr(fd),
		uintptr(unsafe.Pointer(&iovecs[0])), uintptr(len(iovecs)))
	return int(n), errno
}

// writevRaw gathers one writev(2) from bufs; the stdlib has no wrapper.
func writevRaw(fd int, bufs [][]byte) (int, syscall.Errno) {
	if len(bufs) == 0 {
		return 0, 0
	}
	iovecs := make([]syscall.Iovec, len(bufs))
	for i, buf := range bufs {
		iovecs[i] = syscall.Iovec{Base: &buf[0], Len: uint64(len(buf))}
	}
	n, _, errno := syscall.Syscall(syscall.SYS_WRITEV, uintptr(fd),
		uintptr(unsafe.Pointer(&iovecs[0])), uintptr(len(iovecs)))
	return int(n), errno
}

// handlePipe2 creates a pipe with flags. Reply: the read and write near
// fds.
func handlePipe2(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	var fds [2]int
	if err := syscall.Pipe2(fds[:], int(u32le(payload))); err != nil {
		return fail(err)
	}
	read, errno := nearFDImpl(fds[0])
	if errno != 0 {
		return nil, nil, errno
	}
	write, errno := nearFDImpl(fds[1])
	if errno != 0 {
		syscall.Close(read)
		return nil, nil, errno
	}
	body := u32(uint32(read))
	body = binary.LittleEndian.AppendUint32(body, uint32(write))
	return body, nil, 0
}

// handleFsync flushes the near fd to storage.
func handleFsync(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	if err := syscall.Fsync(int(u32le(payload))); err != nil {
		return fail(err)
	}
	return nil, nil, 0
}

// handleFtruncate shortens the near fd to size.
func handleFtruncate(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	if len(payload) != 12 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := u32le(payload[0:4])
	size := int64(binary.LittleEndian.Uint64(payload[4:12]))
	if err := syscall.Ftruncate(int(near), size); err != nil {
		return fail(err)
	}
	return nil, nil, 0
}

// handleGetrandom fills the reply with up to length random bytes; the
// client chunks at maxReadChunk, so larger lengths are invalid.
func handleGetrandom(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	if len(payload) != 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	length := u32le(payload[0:4])
	flags := u32le(payload[4:8])
	if length > maxReadChunk {
		return nil, nil, int32(syscall.EINVAL)
	}
	buf := make([]byte, length)
	n, errno := getrandomRaw(buf, flags)
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	return buf[:n], nil, 0
}

// handleGetdents64 reads one batch of linux_dirent64 entries from the near
// fd; the reply body is the raw bytes as the kernel wrote them. The client
// chunks at maxReadChunk, so larger counts are invalid.
func handleGetdents64(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	if len(payload) != 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := u32le(payload[0:4])
	count := u32le(payload[4:8])
	if count > maxReadChunk {
		return nil, nil, int32(syscall.EINVAL)
	}
	buf := direntBuf(int(count))
	n, _, errno := syscall.Syscall(syscall.SYS_GETDENTS64, uintptr(near),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	return buf[:n], nil, 0
}

// handleFaccessat checks path's accessibility relative to dirfd
// (AT_FDCWD for the thread's working directory) with mode and flags.
func handleFaccessat(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	if len(payload) < 12 {
		return nil, nil, int32(syscall.EINVAL)
	}
	dirfd := int32(u32le(payload[0:4]))
	mode := u32le(payload[4:8])
	flags := u32le(payload[8:12])
	path, rest, ok := nextNul(payload[12:])
	if !ok || len(rest) != 0 {
		return nil, nil, int32(syscall.EINVAL)
	}
	if err := syscall.Faccessat(int(dirfd), path, mode, int(flags)); err != nil {
		return fail(err)
	}
	return nil, nil, 0
}

// fail renders err as a handler reply: the message rides the side channel,
// the errno the return value.
func fail(err error) ([]byte, []int, int32) {
	return []byte(err.Error()), nil, rsyscall.Errnum(err)
}
