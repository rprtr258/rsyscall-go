package socket

import (
	"encoding/binary"
	"syscall"

	"integration/rsyscall"
	"integration/rsyscall/structs"
)

// scmMaxFd is SCM_MAX_FD: the most fds one SCM_RIGHTS message carries.
const scmMaxFd = 253

// dupFD dups fd to the lowest free number >= min, with close-on-exec set.
// The kernel does the scanning, so the result avoids 0-3 and runtime fds
// when min is 10.
func dupFD(fd, min int) (int, syscall.Errno) {
	newfd, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_DUPFD_CLOEXEC, uintptr(min))
	if errno != 0 {
		return -1, errno
	}
	return int(newfd), 0
}

// Sendto sends data over the socket to sa; sa may be nil on a connected
// socket. It returns the number of bytes sent.
func Sendto(fd *rsyscall.FileDescriptor, data []byte, flags int, sa structs.Sockaddr) (int, error) {
	near, err := fd.Near()
	if err != nil {
		return 0, err
	}
	var saWire []byte
	if sa != nil {
		saWire = sa.Marshal()
	}
	if len(saWire)+len(data) > rsyscall.MaxPayload-10 {
		return 0, syscall.EINVAL
	}
	if fd.IsLocal() {
		var sysSa syscall.Sockaddr
		if sa != nil {
			sysSa, err = sockaddrToSyscall(sa)
			if err != nil {
				return 0, err
			}
		}
		if err := syscall.Sendto(near, data, flags, sysSa); err != nil {
			return 0, err
		}
		return len(data), nil
	}
	payload := binary.LittleEndian.AppendUint32(u32(near), uint32(flags))
	payload = append(payload, u16(len(saWire))...)
	payload = append(payload, saWire...)
	payload = append(payload, data...)
	body, _, err := fd.Task().Call(opSendto, payload, nil)
	if err != nil {
		return 0, err
	}
	if len(body) < 4 {
		return 0, errShortReply
	}
	return int(binary.LittleEndian.Uint32(body)), nil
}

// Recvfrom receives up to len(buf) bytes on the socket and returns the
// count with the sender's address, or nil when the message carried none.
func Recvfrom(fd *rsyscall.FileDescriptor, buf []byte, flags int) (int, structs.Sockaddr, error) {
	near, err := fd.Near()
	if err != nil {
		return 0, nil, err
	}
	if len(buf) > maxRecvLen {
		return 0, nil, syscall.EINVAL
	}
	if fd.IsLocal() {
		n, sysSa, err := syscall.Recvfrom(near, buf, flags)
		return n, syscallToSockaddr(sysSa), err
	}
	payload := binary.LittleEndian.AppendUint32(u32(near), uint32(flags))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(len(buf)))
	body, _, err := fd.Task().Call(opRecvfrom, payload, nil)
	if err != nil {
		return 0, nil, err
	}
	if len(body) < 4 {
		return 0, nil, errShortReply
	}
	n := int(binary.LittleEndian.Uint32(body))
	if 4+n > len(body) {
		return 0, nil, errShortReply
	}
	copy(buf, body[4:4+n])
	sa, err := wireToSockaddr(body[4+n:])
	if err != nil {
		return n, nil, err
	}
	return n, sa, nil
}

// Sendmsg sends data on the socket, transmitting the rights descriptors as
// an SCM_RIGHTS control message; the receiving side's Recvmsg returns
// handles on them. Flags are sendmsg(2) flags.
func Sendmsg(fd *rsyscall.FileDescriptor, data []byte, rights []*rsyscall.FileDescriptor, flags int) (int, error) {
	near, err := fd.Near()
	if err != nil {
		return 0, err
	}
	if len(data) > rsyscall.MaxPayload-10 {
		return 0, syscall.EINVAL
	}
	if fd.IsLocal() {
		var oob []byte
		if len(rights) > 0 {
			oob, err = rightsControl(rights)
			if err != nil {
				return 0, err
			}
		}
		return syscall.SendmsgN(near, data, oob, nil, flags)
	}
	payload := binary.LittleEndian.AppendUint32(u32(near), uint32(flags))
	payload = append(payload, u16(len(data))...)
	payload = append(payload, data...)
	nums, err := rightNums(rights)
	if err != nil {
		return 0, err
	}
	body, _, err := fd.Task().Call(opSendmsg, payload, nums)
	if err != nil {
		return 0, err
	}
	if len(body) < 4 {
		return 0, errShortReply
	}
	return int(binary.LittleEndian.Uint32(body)), nil
}

// Recvmsg receives up to len(buf) bytes on the socket, returning the count
// and handles on any descriptors sent via SCM_RIGHTS. Non-rights control
// messages are dropped.
func Recvmsg(fd *rsyscall.FileDescriptor, buf []byte, flags int) (int, []*rsyscall.FileDescriptor, error) {
	near, err := fd.Near()
	if err != nil {
		return 0, nil, err
	}
	if len(buf) > maxRecvLen {
		return 0, nil, syscall.EINVAL
	}
	if fd.IsLocal() {
		oob := make([]byte, syscall.CmsgSpace(4*scmMaxFd))
		n, oobn, _, _, err := syscall.Recvmsg(near, buf, oob, flags)
		if err != nil {
			return 0, nil, err
		}
		fds, err := rsyscall.ParseRights(oob[:oobn])
		if err != nil {
			return n, nil, err
		}
		handles := make([]*rsyscall.FileDescriptor, len(fds))
		for i, f := range fds {
			if err := setCloexec(f); err != nil {
				closeAll(fds)
				return n, nil, err
			}
			handles[i] = rsyscall.LocalThread.InheritFD(f)
		}
		return n, handles, nil
	}
	payload := binary.LittleEndian.AppendUint32(u32(near), uint32(flags))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(len(buf)))
	body, fds, err := fd.Task().Call(opRecvmsg, payload, nil)
	if err != nil {
		return 0, nil, err
	}
	off := 4 * len(fds)
	if len(body) < off+4 {
		return 0, nil, errShortReply
	}
	n := int(binary.LittleEndian.Uint32(body[off : off+4]))
	if off+4+n > len(body) {
		return 0, nil, errShortReply
	}
	copy(buf, body[off+4:off+4+n])
	handles := make([]*rsyscall.FileDescriptor, len(fds))
	for i := range fds {
		handles[i] = rsyscall.NewFD(fd.Task(), int(binary.LittleEndian.Uint32(body[4*i:4*i+4])), fds[i])
	}
	return n, handles, nil
}

// rightNums returns the descriptors' parent-side numbers, for transmission
// as fdArgs of a remote op.
func rightNums(rights []*rsyscall.FileDescriptor) ([]int, error) {
	nums := make([]int, len(rights))
	for i, r := range rights {
		n, err := r.LocalFD()
		if err != nil {
			return nil, err
		}
		nums[i] = n
	}
	return nums, nil
}

// rightsControl builds the SCM_RIGHTS control message transmitting the
// descriptors' parent-side copies.
func rightsControl(rights []*rsyscall.FileDescriptor) ([]byte, error) {
	if len(rights) > scmMaxFd {
		return nil, syscall.EINVAL
	}
	nums := make([]int, len(rights))
	for i, r := range rights {
		n, err := r.LocalFD()
		if err != nil {
			return nil, err
		}
		nums[i] = n
	}
	return syscall.UnixRights(nums...), nil
}

// closeAll closes every fd in the slice.
func closeAll(fds []int) {
	for _, fd := range fds {
		syscall.Close(fd)
	}
}

// handleSendto sends the request's data from a near fd, optionally to the
// request's address, and returns the byte count.
func handleSendto(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) < 10 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	flags := int(binary.LittleEndian.Uint32(payload[4:8]))
	saLen := int(binary.LittleEndian.Uint16(payload[8:10]))
	if len(payload) < 10+saLen {
		return nil, nil, int32(syscall.EINVAL)
	}
	var sysSa syscall.Sockaddr
	if saLen > 0 {
		var errno int32
		sysSa, errno = wireToSyscallSockaddr(payload[10 : 10+saLen])
		if errno != 0 {
			return nil, nil, errno
		}
	}
	data := payload[10+saLen:]
	if err := syscall.Sendto(near, data, flags, sysSa); err != nil {
		return fail(err)
	}
	return u32(len(data)), nil, 0
}

// handleRecvfrom receives up to the request's length on a near fd and
// returns the count, the data, and the sender's address.
func handleRecvfrom(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 12 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	flags := int(binary.LittleEndian.Uint32(payload[4:8]))
	length := int(binary.LittleEndian.Uint32(payload[8:12]))
	if length > maxRecvLen {
		return nil, nil, int32(syscall.EINVAL)
	}
	buf := make([]byte, length)
	n, sysSa, err := syscall.Recvfrom(near, buf, flags)
	if err != nil {
		return fail(err)
	}
	wire, errno := syscallSockaddrToWire(sysSa)
	if errno != 0 {
		return nil, nil, errno
	}
	body := binary.LittleEndian.AppendUint32(nil, uint32(n))
	body = append(body, buf[:n]...)
	body = append(body, wire...)
	return body, nil, 0
}

// handleSendmsg sends the request's data from a near fd, transmitting the
// request's SCM_RIGHTS fds, and returns the byte count.
func handleSendmsg(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) < 10 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	flags := int(binary.LittleEndian.Uint32(payload[4:8]))
	dataLen := int(binary.LittleEndian.Uint16(payload[8:10]))
	if len(payload) < 10+dataLen {
		return nil, nil, int32(syscall.EINVAL)
	}
	data := payload[10 : 10+dataLen]
	var oob []byte
	if len(fdArgs) > 0 {
		oob = syscall.UnixRights(fdArgs...)
	}
	n, err := syscall.SendmsgN(near, data, oob, nil, flags)
	// The transmitted fds were request-scoped near dups; the receiver now
	// holds kernel copies, so the nears die with the request.
	closeAll(fdArgs)
	if err != nil {
		return fail(err)
	}
	return u32(n), nil, 0
}

// handleRecvmsg receives up to the request's length on a near fd, dup-ing
// any SCM_RIGHTS fds to near numbers for the reply: nears first in the
// body (per Thread.Call's convention), then the count and the data.
func handleRecvmsg(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 12 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	flags := int(binary.LittleEndian.Uint32(payload[4:8]))
	length := int(binary.LittleEndian.Uint32(payload[8:12]))
	if length > maxRecvLen {
		return nil, nil, int32(syscall.EINVAL)
	}
	buf := make([]byte, length)
	oob := make([]byte, syscall.CmsgSpace(4*scmMaxFd))
	n, oobn, _, _, err := syscall.Recvmsg(near, buf, oob, flags)
	if err != nil {
		return fail(err)
	}
	rcvFds, err := rsyscall.ParseRights(oob[:oobn])
	if err != nil {
		closeAll(rcvFds)
		return nil, nil, int32(syscall.EINVAL)
	}
	nears := make([]int, len(rcvFds))
	for i, fd := range rcvFds {
		newfd, errno := dupFD(fd, 10)
		if errno != 0 {
			closeAll(rcvFds)
			closeAll(nears[:i])
			return nil, nil, int32(errno)
		}
		syscall.Close(fd)
		nears[i] = newfd
	}
	body := make([]byte, 0, 4*len(nears)+4+n)
	for _, nn := range nears {
		body = binary.LittleEndian.AppendUint32(body, uint32(nn))
	}
	body = binary.LittleEndian.AppendUint32(body, uint32(n))
	body = append(body, buf[:n]...)
	return body, nears, 0
}
