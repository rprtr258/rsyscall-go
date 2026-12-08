package epoll

import (
	"encoding/binary"
	"errors"
	"syscall"
	"unsafe"

	"integration/rsyscall"
)

// handleEpollCreate1 serves op 0x38: epoll_create1 with CLOEXEC. Reply: the
// near fd number.
func handleEpollCreate1(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 {
		rsyscall.CloseFds(fdArgs)
		return nil, nil, int32(syscall.EINVAL)
	}
	fd, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	near, err := rsyscallDupNear(fd, 10)
	if err != nil {
		syscall.Close(fd)
		return nil, nil, rsyscall.Errnum(err)
	}
	return u32(near), nil, 0
}

// handleEpollCtl serves op 0x39: the payload is
// [epfd u32][op u32][near u32][events u32][id u64].
func handleEpollCtl(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) != 24 {
		rsyscall.CloseFds(fdArgs)
		return nil, nil, int32(syscall.EINVAL)
	}
	epfd := int(binary.LittleEndian.Uint32(payload[0:4]))
	ctlOp := int(binary.LittleEndian.Uint32(payload[4:8]))
	near := int(binary.LittleEndian.Uint32(payload[8:12]))
	events := binary.LittleEndian.Uint32(payload[12:16])
	id := binary.LittleEndian.Uint64(payload[16:24])
	ev := syscall.EpollEvent{Events: events, Fd: int32(id)}
	if err := syscall.EpollCtl(epfd, ctlOp, near, &ev); err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return nil, nil, 0
}

// handleEpollWait serves op 0x3a: the payload is
// [epfd u32][maxevents u32][timeout ms u32]; the reply is [count u32] then
// count × [events u32][pad u32][id u64]. One blocking wait per call; the
// client's pump loops, so other ops queue behind a wait for at most the
// timeout.
func handleEpollWait(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) != 12 {
		rsyscall.CloseFds(fdArgs)
		return nil, nil, int32(syscall.EINVAL)
	}
	epfd := int(binary.LittleEndian.Uint32(payload[0:4]))
	maxEvents := int(binary.LittleEndian.Uint32(payload[4:8]))
	timeout := int(binary.LittleEndian.Uint32(payload[8:12]))
	if timeout == int(waitForever) {
		timeout = -1
	}
	if maxEvents == 0 || maxEvents > 64 {
		return nil, nil, int32(syscall.EINVAL)
	}
	evs := make([]syscall.EpollEvent, maxEvents)
	var n int
	for {
		var err error
		n, err = syscall.EpollWait(epfd, evs, timeout)
		if errors.Is(err, syscall.EINTR) {
			// epoll_wait cannot restart itself after a signal (this
			// server forks children, so SIGCHLD is routine); retry.
			continue
		}
		if err != nil {
			return nil, nil, rsyscall.Errnum(err)
		}
		break
	}
	body := make([]byte, 4, 4+n*16)
	binary.LittleEndian.PutUint32(body[0:4], uint32(n))
	for i := 0; i < n; i++ {
		var rec [16]byte
		binary.LittleEndian.PutUint32(rec[0:4], evs[i].Events)
		binary.LittleEndian.PutUint64(rec[8:16], uint64(evs[i].Fd))
		body = append(body, rec[:]...)
	}
	return body, nil, 0
}

// handleRead serves op 0x3b: [near u32][n u32]; reply body: the bytes read.
func handleRead(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) < 8 {
		rsyscall.CloseFds(fdArgs)
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	n := int(binary.LittleEndian.Uint32(payload[4:8]))
	if n > rsyscall.MaxBody {
		return nil, nil, int32(syscall.EINVAL)
	}
	buf := make([]byte, n)
	m, errno := readFD(near, buf)
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	return buf[:m], nil, 0
}

// handleWrite serves op 0x3c: [near u32][n u32][data]; reply: written u32.
func handleWrite(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) < 8 {
		rsyscall.CloseFds(fdArgs)
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	n := int(binary.LittleEndian.Uint32(payload[4:8]))
	if n > len(payload)-8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	written, errno := writeFD(near, payload[8:8+n])
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	return u32(written), nil, 0
}

// handleEpollActivity serves op 0x3d: register this connection's fd — the
// activity fd, what the server reads ops from — on the given epfd,
// edge-triggered and under the reserved activity id, so a root epoller
// blocking in epoll-wait wakes whenever new ops arrive. Reply: the near
// fd number.
func handleEpollActivity(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) != 4 {
		rsyscall.CloseFds(fdArgs)
		return nil, nil, int32(syscall.EINVAL)
	}
	epfd := int(binary.LittleEndian.Uint32(payload[0:4]))
	// EPOLLET is bit 31, which Go's syscall package defines as a negative
	// constant; the package's own EventET is the same bit as uint32.
	ev := syscall.EpollEvent{
		Events: uint32(syscall.EPOLLIN) | uint32(syscall.EPOLLPRI) | uint32(syscall.EPOLLERR) |
			uint32(syscall.EPOLLHUP) | uint32(syscall.EPOLLRDHUP) | EventET,
		Fd: int32(idActivity),
	}
	if err := syscall.EpollCtl(epfd, syscall.EPOLL_CTL_ADD, s.ConnFD(), &ev); err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return u32(s.ConnFD()), nil, 0
}

// handleEpollClose serves op 0x3e: close an epfd in the server. Closing
// breaks a root pump blocked in epoll-wait on the closed epfd: the wait
// fails with EBADF and the pump ends delivery.
func handleEpollClose(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) != 4 {
		rsyscall.CloseFds(fdArgs)
		return nil, nil, int32(syscall.EINVAL)
	}
	epfd := int(binary.LittleEndian.Uint32(payload[0:4]))
	syscall.Close(epfd)
	return nil, nil, 0
}

// dupToNear dups fd to a fresh number >= min with CLOEXEC, like every
// server-side fd holder does so execs cannot leak it.
func rsyscallDupNear(fd, min int) (int, error) {
	nfd, errno := rsyscall.DupFD(fd, min)
	if errno != 0 {
		return 0, errno
	}
	return nfd, nil
}

// readFD reads into buf on the server side.
func readFD(near int, buf []byte) (int, syscall.Errno) {
	if len(buf) == 0 {
		return 0, 0
	}
	n, _, errno := syscall.Syscall(syscall.SYS_READ, uintptr(near),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return int(n), errno
}

// writeFD writes buf on the server side.
func writeFD(near int, buf []byte) (int, syscall.Errno) {
	if len(buf) == 0 {
		return 0, 0
	}
	n, _, errno := syscall.Syscall(syscall.SYS_WRITE, uintptr(near),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return int(n), errno
}

func u32(v int) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], uint32(v))
	return b[:]
}
