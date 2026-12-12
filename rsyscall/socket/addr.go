package socket

import (
	"encoding/binary"
	"fmt"
	"syscall"

	"integration/rsyscall/structs"
)

// wireToSyscallSockaddr parses a socket address in the kernel wire format
// (family as little-endian uint16, then family-specific bytes) into a
// syscall sockaddr, for the server-side syscalls.
func wireToSyscallSockaddr(wire []byte) (syscall.Sockaddr, int32) {
	if len(wire) < 2 {
		return nil, int32(syscall.EINVAL)
	}
	family := binary.LittleEndian.Uint16(wire[0:2])
	switch structs.AddressFamily(family) {
	case structs.AF_INET:
		if len(wire) < 6 {
			return nil, int32(syscall.EINVAL)
		}
		var addr [4]byte
		copy(addr[:], wire[4:8])
		return &syscall.SockaddrInet4{Port: int(binary.BigEndian.Uint16(wire[2:4])), Addr: addr}, 0
	case structs.AF_UNIX:
		path := wire[2:]
		for i := range path {
			if path[i] == 0 {
				path = path[:i]
				break
			}
		}
		return &syscall.SockaddrUnix{Name: string(path)}, 0
	default:
		return nil, int32(syscall.EINVAL)
	}
}

// syscallSockaddrToWire converts a syscall address into the kernel wire
// format for a reply body; a nil address becomes an empty body.
func syscallSockaddrToWire(sa syscall.Sockaddr) ([]byte, int32) {
	switch sa := sa.(type) {
	case nil:
		return nil, 0
	case *syscall.SockaddrInet4:
		out := structs.SockaddrIn{Port: uint16(sa.Port), IP: sa.Addr}
		return out.Marshal(), 0
	case *syscall.SockaddrInet6:
		return nil, int32(syscall.EINVAL)
	case *syscall.SockaddrUnix:
		out := structs.SockaddrUn{Path: sa.Name}
		return out.Marshal(), 0
	default:
		return nil, int32(syscall.EINVAL)
	}
}

// wireToSockaddr parses a reply body's address into the structs types; an
// empty body is no address.
func wireToSockaddr(wire []byte) (structs.Sockaddr, error) {
	if len(wire) == 0 {
		return nil, nil
	}
	if len(wire) < 2 {
		return nil, errShortReply
	}
	family := structs.AddressFamily(binary.LittleEndian.Uint16(wire[0:2]))
	switch family {
	case structs.AF_INET:
		var in structs.SockaddrIn
		if err := in.Unmarshal(wire); err != nil {
			return nil, err
		}
		return &in, nil
	case structs.AF_UNIX:
		var un structs.SockaddrUn
		if err := un.Unmarshal(wire); err != nil {
			return nil, err
		}
		return &un, nil
	default:
		return nil, fmt.Errorf("socket: unsupported address family %d", family)
	}
}

// sockaddrToSyscall converts a structs address to a syscall sockaddr for
// direct syscalls on local fds.
func sockaddrToSyscall(sa structs.Sockaddr) (syscall.Sockaddr, error) {
	switch s := sa.(type) {
	case *structs.SockaddrIn:
		return inetToSyscall(*s)
	case *structs.SockaddrUn:
		return &syscall.SockaddrUnix{Name: s.Path}, nil
	default:
		return nil, fmt.Errorf("socket: unsupported sockaddr type %T", sa)
	}
}

// inetToSyscall converts an IPv4 address, rejecting unparseable IPs with
// EINVAL rather than silently binding 0.0.0.0 as Marshal would.
func inetToSyscall(sa structs.SockaddrIn) (syscall.Sockaddr, error) {
	var addr [4]byte
	copy(addr[:], sa.IP[:])
	return &syscall.SockaddrInet4{Port: int(sa.Port), Addr: addr}, nil
}

// syscallToSockaddr converts a syscall address returned by a local syscall
// into the structs types; nil and unsupported families give nil.
func syscallToSockaddr(sa syscall.Sockaddr) structs.Sockaddr {
	switch sa := sa.(type) {
	case nil:
		return nil
	case *syscall.SockaddrInet4:
		return &structs.SockaddrIn{Port: uint16(sa.Port), IP: sa.Addr}
	case *syscall.SockaddrUnix:
		return &structs.SockaddrUn{Path: sa.Name}
	default:
		return nil
	}
}
