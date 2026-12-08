package rsyscall

import (
	"net"
	"syscall"
)

// AddressFamily is a socket address family.
type AddressFamily int

const (
	AF_INET AddressFamily = AddressFamily(syscall.AF_INET)
)

// SocketType is a socket type.
type SocketType int

const (
	SOCK_STREAM SocketType = SocketType(syscall.SOCK_STREAM)
)

// SockaddrIn is an IPv4 socket address.
type SockaddrIn struct {
	Port uint16
	IP   string
}

// FileDescriptor is a file descriptor owned by this process. Syscalls on it
// run here; an fd created in a cloned thread is transported into this
// process when created, so it is usable directly.
type FileDescriptor struct {
	fd int
}

// Bind binds the socket to sa.
func (fd *FileDescriptor) Bind(sa SockaddrIn) error {
	ip := net.ParseIP(sa.IP).To4()
	if ip == nil {
		return syscall.EINVAL
	}
	var addr [4]byte
	copy(addr[:], ip)
	return syscall.Bind(fd.fd, &syscall.SockaddrInet4{Port: int(sa.Port), Addr: addr})
}

// Listen marks the socket as accepting connections.
func (fd *FileDescriptor) Listen(backlog int) error {
	return syscall.Listen(fd.fd, backlog)
}

// Sockname returns the address the socket is bound to.
func (fd *FileDescriptor) Sockname() (SockaddrIn, error) {
	sa, err := syscall.Getsockname(fd.fd)
	if err != nil {
		return SockaddrIn{}, err
	}
	inet, ok := sa.(*syscall.SockaddrInet4)
	if !ok {
		return SockaddrIn{}, syscall.EINVAL
	}
	return SockaddrIn{Port: uint16(inet.Port), IP: net.IP(inet.Addr[:]).String()}, nil
}
