package socket

import (
	"encoding/binary"
	"syscall"
	"unsafe"

	"integration/rsyscall"
	"integration/rsyscall/structs"
)

// Bind binds the socket to sa.
func Bind(fd *rsyscall.FileDescriptor, sa structs.Sockaddr) error {
	if sa == nil {
		return syscall.EINVAL
	}
	// Validate first so an unparseable IPv4 string fails with EINVAL on
	// both paths instead of Marshal's silent 0.0.0.0.
	sysSa, err := sockaddrToSyscall(sa)
	if err != nil {
		return err
	}
	near, err := fd.Near()
	if err != nil {
		return err
	}
	if fd.IsLocal() {
		return syscall.Bind(near, sysSa)
	}
	wire := sa.Marshal()
	payload := append(u32(near), append(u16(len(wire)), wire...)...)
	_, _, err = fd.Task().Call(opBind, payload, nil)
	return err
}

// Listen marks the socket as accepting connections.
func Listen(fd *rsyscall.FileDescriptor, backlog int) error {
	near, err := fd.Near()
	if err != nil {
		return err
	}
	if fd.IsLocal() {
		return syscall.Listen(near, backlog)
	}
	payload := binary.LittleEndian.AppendUint32(u32(near), uint32(backlog))
	_, _, err = fd.Task().Call(opListen, payload, nil)
	return err
}

// Accept blocks for a connection on the listening socket and returns the
// accepted socket with the peer's address.
func Accept(fd *rsyscall.FileDescriptor) (*rsyscall.FileDescriptor, structs.Sockaddr, error) {
	return accept(fd, 0, opAccept)
}

// Accept4 is Accept with accept4(2) flags (SOCK_CLOEXEC, SOCK_NONBLOCK).
func Accept4(fd *rsyscall.FileDescriptor, flags uint32) (*rsyscall.FileDescriptor, structs.Sockaddr, error) {
	return accept(fd, flags, opAccept4)
}

// accept serves both accept ops; op picks the syscall and the wire op.
func accept(fd *rsyscall.FileDescriptor, flags uint32, op byte) (*rsyscall.FileDescriptor, structs.Sockaddr, error) {
	near, err := fd.Near()
	if err != nil {
		return nil, nil, err
	}
	if fd.IsLocal() {
		var nfd int
		var sysSa syscall.Sockaddr
		if op == opAccept {
			nfd, sysSa, err = syscall.Accept(near)
		} else {
			nfd, sysSa, err = syscall.Accept4(near, int(flags))
		}
		if err != nil {
			return nil, nil, err
		}
		return rsyscall.LocalThread.InheritFD(nfd), syscallToSockaddr(sysSa), nil
	}
	var payload []byte
	if op == opAccept {
		payload = u32(near)
	} else {
		payload = binary.LittleEndian.AppendUint32(u32(near), flags)
	}
	body, fds, err := fd.Task().Call(op, payload, nil)
	if err != nil {
		return nil, nil, err
	}
	if len(fds) != 1 || len(body) < 4 {
		return nil, nil, errShortReply
	}
	sa, err := wireToSockaddr(body[4:])
	if err != nil {
		return nil, nil, err
	}
	return rsyscall.NewFD(fd.Task(), int(binary.LittleEndian.Uint32(body[:4])), fds[0]), sa, nil
}

// Connect connects the socket to sa.
func Connect(fd *rsyscall.FileDescriptor, sa structs.Sockaddr) error {
	if sa == nil {
		return syscall.EINVAL
	}
	sysSa, err := sockaddrToSyscall(sa)
	if err != nil {
		return err
	}
	near, err := fd.Near()
	if err != nil {
		return err
	}
	if fd.IsLocal() {
		return syscall.Connect(near, sysSa)
	}
	wire := sa.Marshal()
	payload := append(u32(near), append(u16(len(wire)), wire...)...)
	_, _, err = fd.Task().Call(opConnect, payload, nil)
	return err
}

// Getsockname returns the address the socket is bound to, or nil when it
// has none.
func Getsockname(fd *rsyscall.FileDescriptor) (structs.Sockaddr, error) {
	return sockname(fd, false)
}

// Getpeername returns the address of the socket's peer, or nil when it has
// none.
func Getpeername(fd *rsyscall.FileDescriptor) (structs.Sockaddr, error) {
	return sockname(fd, true)
}

// sockname serves both address-inspection ops; peer picks the syscall.
func sockname(fd *rsyscall.FileDescriptor, peer bool) (structs.Sockaddr, error) {
	near, err := fd.Near()
	if err != nil {
		return nil, err
	}
	if fd.IsLocal() {
		var sysSa syscall.Sockaddr
		if peer {
			sysSa, err = syscall.Getpeername(near)
		} else {
			sysSa, err = syscall.Getsockname(near)
		}
		if err != nil {
			return nil, err
		}
		return syscallToSockaddr(sysSa), nil
	}
	op := byte(opGetSockname)
	if peer {
		op = opGetPeername
	}
	body, _, err := fd.Task().Call(op, u32(near), nil)
	if err != nil {
		return nil, err
	}
	return wireToSockaddr(body)
}

// Shutdown shuts down part of a full-duplex connection: SHUT_RD, SHUT_WR,
// or SHUT_RDWR.
func Shutdown(fd *rsyscall.FileDescriptor, how int) error {
	near, err := fd.Near()
	if err != nil {
		return err
	}
	if fd.IsLocal() {
		return syscall.Shutdown(near, how)
	}
	payload := binary.LittleEndian.AppendUint32(u32(near), uint32(how))
	_, _, err = fd.Task().Call(opShutdown, payload, nil)
	return err
}

// Setsockopt sets the option to the value bytes, e.g.
// binary.LittleEndian.AppendUint32(nil, 1) for a boolean flag.
func Setsockopt(fd *rsyscall.FileDescriptor, level, optname int, optval []byte) error {
	near, err := fd.Near()
	if err != nil {
		return err
	}
	if len(optval) > rsyscall.MaxPayload-12 {
		return syscall.EINVAL
	}
	if fd.IsLocal() {
		return setsockoptRaw(near, level, optname, optval)
	}
	payload := binary.LittleEndian.AppendUint32(u32(near), uint32(level))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(optname))
	payload = append(payload, optval...)
	_, _, err = fd.Task().Call(opSetsockopt, payload, nil)
	return err
}

// Getsockopt reads the option into optval, whose length is the requested
// maximum, and returns the number of bytes the kernel wrote.
func Getsockopt(fd *rsyscall.FileDescriptor, level, optname int, optval []byte) (int, error) {
	near, err := fd.Near()
	if err != nil {
		return 0, err
	}
	if len(optval) > rsyscall.MaxBody {
		return 0, syscall.EINVAL
	}
	if fd.IsLocal() {
		return getsockoptRaw(near, level, optname, optval)
	}
	payload := binary.LittleEndian.AppendUint32(u32(near), uint32(level))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(optname))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(len(optval)))
	body, _, err := fd.Task().Call(opGetsockopt, payload, nil)
	if err != nil {
		return 0, err
	}
	if len(body) > len(optval) {
		return 0, errShortReply
	}
	copy(optval, body)
	return len(body), nil
}

// setsockoptRaw issues setsockopt(2) with a byte value.
func setsockoptRaw(near, level, optname int, optval []byte) error {
	var ptr unsafe.Pointer
	if len(optval) > 0 {
		ptr = unsafe.Pointer(&optval[0])
	}
	_, _, errno := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(near), uintptr(level), uintptr(optname), uintptr(ptr), uintptr(len(optval)), 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// getsockoptRaw issues getsockopt(2) and returns the option length the
// kernel reported.
func getsockoptRaw(near, level, optname int, optval []byte) (int, error) {
	var ptr unsafe.Pointer
	var vlen uint32
	if len(optval) > 0 {
		ptr = unsafe.Pointer(&optval[0])
		vlen = uint32(len(optval))
	}
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(near), uintptr(level), uintptr(optname), uintptr(ptr), uintptr(unsafe.Pointer(&vlen)), 0)
	if errno != 0 {
		return 0, errno
	}
	if int(vlen) > len(optval) {
		return 0, errShortReply
	}
	return int(vlen), nil
}

// sockaddrArg extracts the request's near fd and sockaddr wire bytes; the
// wire is length-prefixed with uint16.
func sockaddrArg(payload []byte) (int, []byte, int32) {
	if len(payload) < 6 {
		return 0, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	saLen := int(binary.LittleEndian.Uint16(payload[4:6]))
	if len(payload) < 6+saLen {
		return 0, nil, int32(syscall.EINVAL)
	}
	return near, payload[6 : 6+saLen], 0
}

// sockoptArg extracts the request's near fd, level, and option name, plus
// the trailing option bytes (the value for set, the u32 max length for
// get).
func sockoptArg(payload []byte) (near, level, optname int, optval []byte, errno int32) {
	if len(payload) < 12 {
		return 0, 0, 0, nil, int32(syscall.EINVAL)
	}
	near = int(binary.LittleEndian.Uint32(payload[0:4]))
	level = int(binary.LittleEndian.Uint32(payload[4:8]))
	optname = int(binary.LittleEndian.Uint32(payload[8:12]))
	return near, level, optname, payload[12:], 0
}

// handleBind binds a near fd to the request's socket address.
func handleBind(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	near, wire, errno := sockaddrArg(payload)
	if errno != 0 {
		return nil, nil, errno
	}
	sa, errno := wireToSyscallSockaddr(wire)
	if errno != 0 {
		return nil, nil, errno
	}
	if err := syscall.Bind(near, sa); err != nil {
		return fail(err)
	}
	return nil, nil, 0
}

// handleConnect connects a near fd to the request's socket address.
func handleConnect(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	near, wire, errno := sockaddrArg(payload)
	if errno != 0 {
		return nil, nil, errno
	}
	sa, errno := wireToSyscallSockaddr(wire)
	if errno != 0 {
		return nil, nil, errno
	}
	if err := syscall.Connect(near, sa); err != nil {
		return fail(err)
	}
	return nil, nil, 0
}

// handleListen marks a near fd as accepting connections.
func handleListen(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	backlog := int(binary.LittleEndian.Uint32(payload[4:8]))
	if err := syscall.Listen(near, backlog); err != nil {
		return fail(err)
	}
	return nil, nil, 0
}

// acceptReply packs the accepted fd's near number and peer address.
func acceptReply(near int, sa syscall.Sockaddr) ([]byte, []int, int32) {
	wire, errno := syscallSockaddrToWire(sa)
	if errno != 0 {
		syscall.Close(near)
		return nil, nil, errno
	}
	return append(u32(near), wire...), []int{near}, 0
}

// handleAccept serves accept(2) on a near fd.
func handleAccept(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload))
	nfd, sa, err := syscall.Accept(near)
	if err != nil {
		return fail(err)
	}
	anear, err := moveToNear(nfd, 10)
	if err != nil {
		syscall.Close(nfd)
		return fail(err)
	}
	return acceptReply(anear, sa)
}

// handleAccept4 serves accept4(2) on a near fd.
func handleAccept4(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	flags := int(binary.LittleEndian.Uint32(payload[4:8]))
	nfd, sa, err := syscall.Accept4(near, flags)
	if err != nil {
		return fail(err)
	}
	anear, err := moveToNear(nfd, 10)
	if err != nil {
		syscall.Close(nfd)
		return fail(err)
	}
	return acceptReply(anear, sa)
}

// handleGetSockname returns a near fd's bound address.
func handleGetSockname(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload))
	sa, err := syscall.Getsockname(near)
	if err != nil {
		return fail(err)
	}
	wire, errno := syscallSockaddrToWire(sa)
	if errno != 0 {
		return nil, nil, errno
	}
	return wire, nil, 0
}

// handleGetPeername returns a near fd's peer address.
func handleGetPeername(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload))
	sa, err := syscall.Getpeername(near)
	if err != nil {
		return fail(err)
	}
	wire, errno := syscallSockaddrToWire(sa)
	if errno != 0 {
		return nil, nil, errno
	}
	return wire, nil, 0
}

// handleShutdown shuts down part of a near fd's connection.
func handleShutdown(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	how := int(binary.LittleEndian.Uint32(payload[4:8]))
	if err := syscall.Shutdown(near, how); err != nil {
		return fail(err)
	}
	return nil, nil, 0
}

// handleSetsockopt sets a near fd's option to the request's value bytes.
func handleSetsockopt(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	near, level, optname, optval, errno := sockoptArg(payload)
	if errno != 0 {
		return nil, nil, errno
	}
	if err := setsockoptRaw(near, level, optname, optval); err != nil {
		return fail(err)
	}
	return nil, nil, 0
}

// handleGetsockopt reads a near fd's option, up to the request's u32
// maximum length, and returns the bytes the kernel wrote.
func handleGetsockopt(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	near, level, optname, optval, errno := sockoptArg(payload)
	if errno != 0 {
		return nil, nil, errno
	}
	if len(optval) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	maxlen := int(binary.LittleEndian.Uint32(optval))
	if maxlen > rsyscall.MaxBody {
		return nil, nil, int32(syscall.EINVAL)
	}
	buf := make([]byte, maxlen)
	n, err := getsockoptRaw(near, level, optname, buf)
	if err != nil {
		return fail(err)
	}
	return buf[:n], nil, 0
}
