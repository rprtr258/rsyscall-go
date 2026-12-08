// Package socket ports rsyscall's sys.socket, sys.netinet, and network
// modules: the socket API on a Thread — socket and socketpair creation,
// bind/listen/accept/connect, address inspection, send/recv with and
// without addresses, sendmsg/recvmsg with SCM_RIGHTS descriptor passing,
// shutdown, and socket options. The serialization types for addresses live
// in rsyscall/struct; connections between tasks are opened with
// OpenChannels and carried as Connection.
//
// Syscalls run in the owning task's context: on the local thread directly,
// in a remote thread's server via these ops (design.md "Op number
// registry"). Every function takes or returns *rsyscall.FileDescriptor
// handles; use-after-Close reports rsyscall.ErrClosedHandle.
//
// Op numbers (design.md "Op number registry"):
//
//	0x28 socket       0x2C accept      0x30 sendto     0x34 shutdown
//	0x29 socketpair   0x2D connect     0x31 recvfrom   0x35 setsockopt
//	0x2A bind         0x2E getsockname 0x32 sendmsg    0x36 getsockopt
//	0x2B listen       0x2F getpeername 0x33 recvmsg    0x37 accept4
//
// Ops that return fds reply with their near numbers at the start of the
// body, one uint32 LE per fd, matching Thread.Call's handle-pairing
// convention. Only SCM_RIGHTS control messages are surfaced; other cmsg
// types are dropped. Blocking ops (accept, recv) block the thread's whole
// main connection while they run, like any syscall on a Thread.
package socket

import (
	"encoding/binary"
	"fmt"
	"syscall"

	"integration/rsyscall"
	"integration/rsyscall/structs"
)

// Socket type flags for socket and accept4, which the syscall package does
// not export.
const (
	SOCK_CLOEXEC  = syscall.SOCK_CLOEXEC
	SOCK_NONBLOCK = syscall.SOCK_NONBLOCK
)

// Shutdown how-values.
const (
	SHUT_RD   = syscall.SHUT_RD
	SHUT_WR   = syscall.SHUT_WR
	SHUT_RDWR = syscall.SHUT_RDWR
)

// Op numbers owned by this package, design.md "Op number registry".
const (
	opSocket      byte = 0x28
	opSocketpair  byte = 0x29
	opBind        byte = 0x2A
	opListen      byte = 0x2B
	opAccept      byte = 0x2C
	opConnect     byte = 0x2D
	opGetSockname byte = 0x2E
	opGetPeername byte = 0x2F
	opSendto      byte = 0x30
	opRecvfrom    byte = 0x31
	opSendmsg     byte = 0x32
	opRecvmsg     byte = 0x33
	opShutdown    byte = 0x34
	opSetsockopt  byte = 0x35
	opGetsockopt  byte = 0x36
	opAccept4     byte = 0x37
)

func init() {
	rsyscall.RegisterOp(opSocket, "socket", handleSocket)
	rsyscall.RegisterOp(opSocketpair, "socketpair", handleSocketpair)
	rsyscall.RegisterOp(opBind, "bind", handleBind)
	rsyscall.RegisterOp(opListen, "listen", handleListen)
	rsyscall.RegisterOp(opAccept, "accept", handleAccept)
	rsyscall.RegisterOp(opConnect, "connect", handleConnect)
	rsyscall.RegisterOp(opGetSockname, "getsockname", handleGetSockname)
	rsyscall.RegisterOp(opGetPeername, "getpeername", handleGetPeername)
	rsyscall.RegisterOp(opSendto, "sendto", handleSendto)
	rsyscall.RegisterOp(opRecvfrom, "recvfrom", handleRecvfrom)
	rsyscall.RegisterOp(opSendmsg, "sendmsg", handleSendmsg)
	rsyscall.RegisterOp(opRecvmsg, "recvmsg", handleRecvmsg)
	rsyscall.RegisterOp(opShutdown, "shutdown", handleShutdown)
	rsyscall.RegisterOp(opSetsockopt, "setsockopt", handleSetsockopt)
	rsyscall.RegisterOp(opGetsockopt, "getsockopt", handleGetsockopt)
	rsyscall.RegisterOp(opAccept4, "accept4", handleAccept4)
}

// maxRecvLen bounds one receive request so the reply (fd nears, received
// count, data, address) fits the protocol's maximum reply body.
const maxRecvLen = 64000

// u32 encodes n as a little-endian uint32 payload field.
func u32(n int) []byte {
	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, uint32(n))
	return out
}

// u16 encodes n as a little-endian uint16 payload field.
func u16(n int) []byte {
	out := make([]byte, 2)
	binary.LittleEndian.PutUint16(out, uint16(n))
	return out
}

// fail turns err into a failed reply: known errnos pass through, anything
// else becomes 255 with the error text in the reply body.
func fail(err error) ([]byte, []int, int32) {
	if errno, ok := err.(syscall.Errno); ok {
		return nil, nil, int32(errno)
	}
	return []byte(err.Error()), nil, 255
}

// errShortReply marks a reply body shorter than the op's format.
var errShortReply = fmt.Errorf("socket: op returned a malformed reply")

// dupToNear dups fd to a fresh near number >= min and closes the original.
func dupToNear(fd, min int) (int, error) {
	near, errno := dupFD(fd, min)
	if errno != 0 {
		return -1, errno
	}
	if err := syscall.Close(fd); err != nil {
		syscall.Close(near)
		return -1, err
	}
	return near, nil
}

// setCloexec sets close-on-exec on fd so stray copies do not leak into
// programs this process starts.
func setCloexec(fd int) error {
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, uintptr(syscall.FD_CLOEXEC))
	if errno != 0 {
		return errno
	}
	return nil
}

// Socket creates a socket with the given domain, type, and protocol in t's
// context: directly on the local thread, in the server via the socket op
// otherwise.
func Socket(t *rsyscall.Thread, domain structs.AddressFamily, typ structs.SocketType, protocol uint32) (*rsyscall.FileDescriptor, error) {
	if t.IsLocal() {
		fd, err := syscall.Socket(int(domain), int(typ), int(protocol))
		if err != nil {
			return nil, err
		}
		return t.InheritFD(fd), nil
	}
	payload := binary.LittleEndian.AppendUint32(u32(int(domain)), uint32(typ))
	payload = binary.LittleEndian.AppendUint32(payload, protocol)
	body, fds, err := t.Call(opSocket, payload, nil)
	if err != nil {
		return nil, err
	}
	if len(fds) != 1 {
		return nil, fmt.Errorf("socket: socket op returned %d fds, want 1", len(fds))
	}
	return rsyscall.NewFD(t, int(binary.LittleEndian.Uint32(body)), fds[0]), nil
}

// Connection is a connected bidirectional channel: the two ends of one
// socketpair. Each end is a FileDescriptor usable with the socket
// operations; Sendmsg with SCM_RIGHTS on one end passes descriptors to
// Recvmsg on the other.
type Connection struct {
	A *rsyscall.FileDescriptor
	B *rsyscall.FileDescriptor
}

// Socketpair creates a connected pair of sockets of the given domain, type,
// and protocol in t's context.
func Socketpair(t *rsyscall.Thread, domain structs.AddressFamily, typ structs.SocketType, protocol uint32) (*Connection, error) {
	if t.IsLocal() {
		pair, err := syscall.Socketpair(int(domain), int(typ), int(protocol))
		if err != nil {
			return nil, err
		}
		for _, fd := range pair {
			if err := setCloexec(fd); err != nil {
				syscall.Close(pair[0])
				syscall.Close(pair[1])
				return nil, err
			}
		}
		return &Connection{A: t.InheritFD(pair[0]), B: t.InheritFD(pair[1])}, nil
	}
	payload := binary.LittleEndian.AppendUint32(u32(int(domain)), uint32(typ))
	payload = binary.LittleEndian.AppendUint32(payload, protocol)
	body, fds, err := t.Call(opSocketpair, payload, nil)
	if err != nil {
		return nil, err
	}
	if len(fds) != 2 {
		return nil, fmt.Errorf("socket: socketpair op returned %d fds, want 2", len(fds))
	}
	return &Connection{
		A: rsyscall.NewFD(t, int(binary.LittleEndian.Uint32(body)), fds[0]),
		B: rsyscall.NewFD(t, int(binary.LittleEndian.Uint32(body[4:8])), fds[1]),
	}, nil
}

// OpenChannels opens n connected bidirectional channels between t and us:
// n AF_UNIX SOCK_STREAM socketpairs, one Connection per channel.
func OpenChannels(t *rsyscall.Thread, n int) ([]*Connection, error) {
	channels := make([]*Connection, 0, n)
	for i := 0; i < n; i++ {
		conn, err := Socketpair(t, structs.AF_UNIX, structs.SOCK_STREAM, 0)
		if err != nil {
			for _, c := range channels {
				c.A.Close()
				c.B.Close()
			}
			return nil, err
		}
		channels = append(channels, conn)
	}
	return channels, nil
}

// handleSocket creates a socket in the server, dups it to a near fd >= 10,
// and sends the near fd's copy to the parent with its number in the reply
// body.
func handleSocket(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 12 {
		return nil, nil, int32(syscall.EINVAL)
	}
	domain := int(binary.LittleEndian.Uint32(payload[0:4]))
	typ := int(binary.LittleEndian.Uint32(payload[4:8]))
	proto := int(binary.LittleEndian.Uint32(payload[8:12]))
	fd, err := syscall.Socket(domain, typ, proto)
	if err != nil {
		return fail(err)
	}
	near, err := dupToNear(fd, 10)
	if err != nil {
		syscall.Close(fd)
		return fail(err)
	}
	return u32(near), []int{near}, 0
}

// handleSocketpair creates a connected pair in the server and returns both
// near fds in the reply body and via SCM_RIGHTS.
func handleSocketpair(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 12 {
		return nil, nil, int32(syscall.EINVAL)
	}
	domain := int(binary.LittleEndian.Uint32(payload[0:4]))
	typ := int(binary.LittleEndian.Uint32(payload[4:8]))
	proto := int(binary.LittleEndian.Uint32(payload[8:12]))
	pair, err := syscall.Socketpair(domain, typ, proto)
	if err != nil {
		return fail(err)
	}
	nears := [2]int{}
	for i, fd := range pair {
		near, err := dupToNear(fd, 10)
		if err != nil {
			syscall.Close(pair[0])
			syscall.Close(pair[1])
			return fail(err)
		}
		nears[i] = near
	}
	body := binary.LittleEndian.AppendUint32(u32(nears[0]), uint32(nears[1]))
	return body, nears[:], 0
}
