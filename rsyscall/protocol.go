package rsyscall

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"syscall"
)

// Wire protocol v2:
//
//	request: op u8 | fdcount u8 | payload_len u16 LE | payload | (SCM_RIGHTS fdArgs)
//	reply:   errno u32 LE | payload | (SCM_RIGHTS returned fds)
//
// fdArgs are parent-side fds transmitted into the child; the child dups
// each one to a fresh number >= 10 and uses that number as the fd's near
// number. The reply payload is uniformly framed as body_len u16 LE followed
// by the body: on errno != 0 the body is the UTF-8 error side-channel
// message (empty for pure errno failures), on success the op's reply data.
// The framing lives inside the payload, so the wire format is exactly as
// specified above; the length prefix is what makes variable-length
// side-channels and reply bodies readable on a stream.

const (
	// SCMMaxFd is SCM_MAX_FD: the most fds one SCM_RIGHTS message carries.
	// Ops needing more than this many fds are invalid by construction.
	SCMMaxFd = 253

	// MaxPayload is the largest request payload, bounded by the u16
	// payload_len field. Domain packages size their op fields against it.
	MaxPayload = 0xFFFF

	// MaxBody is the largest reply body: the u16 body length field minus
	// its own 2 bytes. Memory payloads are chunked by the client at this
	// size across multiple mem-read/mem-write calls.
	MaxBody = 0xFFFF - 2
)

// CmsgSpaceMax sizes the oob control buffer for receiving requests: rights
// arrive with the first byte of a message, so the first recvmsg must always
// have room for the largest legal SCM_RIGHTS message or excess fds are
// truncated away and lost.
var CmsgSpaceMax = syscall.CmsgSpace(4 * SCMMaxFd)

// BuildRequest assembles one request: op, fdcount, payload length, payload.
func BuildRequest(op byte, fdcount int, payload []byte) []byte {
	buf := make([]byte, 4, 4+len(payload))
	buf[0] = op
	buf[1] = byte(fdcount)
	binary.LittleEndian.PutUint16(buf[2:4], uint16(len(payload)))
	return append(buf, payload...)
}

// ParseRights extracts the fds from an SCM_RIGHTS control message.
func ParseRights(oob []byte) ([]int, error) {
	if len(oob) == 0 {
		return nil, nil
	}
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, fmt.Errorf("parsing socket control message: %w", err)
	}
	var fds []int
	for _, msg := range msgs {
		rights, err := syscall.ParseUnixRights(&msg)
		if err != nil {
			return nil, fmt.Errorf("parsing unix rights: %w", err)
		}
		fds = append(fds, rights...)
	}
	return fds, nil
}

// CloseFds closes every fd in fds, ignoring errors.
func CloseFds(fds []int) {
	for _, fd := range fds {
		syscall.Close(fd)
	}
}

// SetCloexec sets the close-on-exec flag on fd.
func SetCloexec(fd int) error {
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, syscall.FD_CLOEXEC)
	if errno != 0 {
		return errno
	}
	return nil
}

// SetFD sets the F_SETFD flag word of fd: FD_CLOEXEC to set close-on-exec,
// 0 to clear it before an exec installs the fd in a program.
func SetFD(fd int, flags int) error {
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, uintptr(flags))
	if errno != 0 {
		return errno
	}
	return nil
}

// DupFD dups fd to the lowest free number >= min, with close-on-exec set.
// The kernel does the scanning, so the result avoids 0-3 and any runtime
// fds when min is 10.
func DupFD(fd int, min int) (int, syscall.Errno) {
	newfd, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_DUPFD_CLOEXEC, uintptr(min))
	if errno != 0 {
		return -1, errno
	}
	return int(newfd), 0
}

// sendReply writes one reply: errno, the framed body, and any returned fds
// via SCM_RIGHTS.
func sendReply(s *ServerConn, errno int32, body []byte, retFds []int) error {
	buf := make([]byte, 6, 6+len(body))
	binary.LittleEndian.PutUint32(buf[0:4], uint32(errno))
	binary.LittleEndian.PutUint16(buf[4:6], uint16(len(body)))
	buf = append(buf, body...)
	if len(retFds) == 0 {
		_, err := s.file.Write(buf)
		return err
	}
	return syscall.Sendmsg(s.fd, buf, syscall.UnixRights(retFds...), nil, 0)
}

// readRequest reads one request from the server side of a connection. The
// received fdArgs are dup'd to fresh near numbers >= 10 before the handler
// runs; the originals are closed. The handler owns the near fds afterward.
func readRequest(s *ServerConn) (op byte, payload []byte, fdArgs []int, err error) {
	var head [4]byte
	oob := make([]byte, CmsgSpaceMax)
	n, oobn, _, _, rerr := syscall.Recvmsg(s.fd, head[:], oob, 0)
	if rerr != nil {
		return 0, nil, nil, rerr
	}
	rcvFds, perr := ParseRights(oob[:oobn])
	if perr != nil {
		return 0, nil, nil, perr
	}
	if n < len(head) {
		if _, err = io.ReadFull(s.file, head[n:]); err != nil {
			CloseFds(rcvFds)
			return 0, nil, nil, err
		}
	}
	op = head[0]
	fdcount := int(head[1])
	plen := binary.LittleEndian.Uint16(head[2:4])
	payload = make([]byte, plen)
	if _, err = io.ReadFull(s.file, payload); err != nil {
		CloseFds(rcvFds)
		return 0, nil, nil, err
	}
	if fdcount != len(rcvFds) || fdcount > SCMMaxFd {
		CloseFds(rcvFds)
		return 0, nil, nil, errors.New("rsyscall: request fdcount does not match transmitted fds")
	}
	nears := make([]int, len(rcvFds))
	for i, fd := range rcvFds {
		near, errno := DupFD(fd, 10)
		if errno != 0 {
			CloseFds(rcvFds)
			CloseFds(nears[:i])
			return 0, nil, nil, errno
		}
		nears[i] = near
	}
	CloseFds(rcvFds)
	return op, payload, nears, nil
}

// WrapErrno renders a wire errno as an error, preferring the server's
// side-channel message when there is one. Known errnos pass through as
// syscall.Errno so errors.Is works across the wire.
func WrapErrno(errno int32, msg []byte) error {
	if errno == 0 {
		return nil
	}
	err := syscall.Errno(errno)
	if len(msg) > 0 {
		return fmt.Errorf("%s: %w", msg, err)
	}
	return err
}
