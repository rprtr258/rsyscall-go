package structs

import (
	"encoding/binary"
	"fmt"
	"syscall"
)

// AddressFamily is a socket address family.
type AddressFamily int

const (
	AF_UNIX = AddressFamily(syscall.AF_UNIX)
	AF_INET = AddressFamily(syscall.AF_INET)
)

// SocketType is a socket type.
type SocketType int

const (
	SOCK_STREAM = SocketType(syscall.SOCK_STREAM)
)

// Sockaddr is a socket address serializable to the kernel's sockaddr wire
// format: the family as a little-endian uint16 (native byte order, like the
// C sa_family field) followed by the family-specific address bytes.
type Sockaddr interface {
	Serializable
	Family() AddressFamily
}

// sizeofSockaddrIn is sizeof(struct sockaddr_in): family, port, address,
// and 8 bytes of zero padding.
const sizeofSockaddrIn = 16

// sizeofSockaddrUnPath is sizeof(((struct sockaddr_un *)0)->sun_path).
const sizeofSockaddrUnPath = 108

// sizeofSockaddrUn is sizeof(struct sockaddr_un).
const sizeofSockaddrUn = 2 + sizeofSockaddrUnPath

// SockaddrIn is an IPv4 socket address. The port is serialized big-endian
// (network byte order), like struct sockaddr_in. IP is a dotted-quad
// string; Marshal serializes an unparseable IP as 0.0.0.0, so validate
// addresses before marshaling when that matters.
type SockaddrIn struct {
	Port uint16
	IP   [4]byte
}

var _ Sockaddr = (*SockaddrIn)(nil)

// Family returns the address family.
func (sa SockaddrIn) Family() AddressFamily { return AF_INET }

// Size returns the wire size of the address.
func (sa SockaddrIn) Size() int { return sizeofSockaddrIn }

// Marshal serializes the address to the kernel's sockaddr_in layout.
func (sa SockaddrIn) Marshal() []byte {
	b := make([]byte, sizeofSockaddrIn)
	binary.LittleEndian.PutUint16(b[0:2], uint16(AF_INET))
	binary.BigEndian.PutUint16(b[2:4], sa.Port)
	copy(b[4:8], sa.IP[:])
	return b
}

// Unmarshal parses the leading bytes of b as sockaddr_in, rejecting other
// families and short input.
func (sa *SockaddrIn) Unmarshal(b []byte) error {
	if len(b) < sizeofSockaddrIn {
		return fmt.Errorf("structs: SockaddrIn needs %d bytes, got %d", sizeofSockaddrIn, len(b))
	}
	if family := AddressFamily(binary.LittleEndian.Uint16(b[0:2])); family != AF_INET {
		return fmt.Errorf("structs: expected family %d, got %d", AF_INET, family)
	}
	*sa = SockaddrIn{
		Port: binary.BigEndian.Uint16(b[2:4]),
		IP:   [4]byte(b[4:8]),
	}
	return nil
}

// SockaddrUn is a unix socket address. Paths longer than 107 bytes are
// truncated on Marshal, since sockaddr_un stores a NUL-terminated 108-byte
// sun_path.
type SockaddrUn struct {
	Path string
}

var _ Sockaddr = (*SockaddrUn)(nil)

// Family returns the address family.
func (sa SockaddrUn) Family() AddressFamily { return AF_UNIX }

// Size returns the wire size of the address.
func (sa SockaddrUn) Size() int { return sizeofSockaddrUn }

// Marshal serializes the address to the kernel's sockaddr_un layout: the
// path, a NUL terminator, and zero padding out to the full sun_path length.
// Paths longer than 107 bytes are truncated so the NUL terminator fits.
func (sa SockaddrUn) Marshal() []byte {
	b := make([]byte, sizeofSockaddrUn)
	binary.LittleEndian.PutUint16(b[0:2], uint16(AF_UNIX))
	copy(b[2:sizeofSockaddrUn-1], sa.Path)
	return b
}

// Unmarshal parses the leading bytes of b as sockaddr_un, taking the path
// up to its NUL terminator and rejecting other families and short input.
func (sa *SockaddrUn) Unmarshal(b []byte) error {
	if len(b) < sizeofSockaddrUn {
		return fmt.Errorf("structs: SockaddrUn needs %d bytes, got %d", sizeofSockaddrUn, len(b))
	}
	if family := AddressFamily(binary.LittleEndian.Uint16(b[0:2])); family != AF_UNIX {
		return fmt.Errorf("structs: expected family %d, got %d", AF_UNIX, family)
	}
	path := b[2:sizeofSockaddrUn]
	if i := indexByte(path, 0); i >= 0 {
		path = path[:i]
	}
	*sa = SockaddrUn{Path: string(path)}
	return nil
}

// indexByte avoids importing bytes for one call.
func indexByte(b []byte, c byte) int {
	for i := range b {
		if b[i] == c {
			return i
		}
	}
	return -1
}
