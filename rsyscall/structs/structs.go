// Package structs provides the serialization primitives shared by the
// rsyscall wire protocol and the domain packages. It ports the rsyscall
// "struct" module: fixed-layout binary types with explicit
// Size/Marshal/Unmarshal, plus socket address types.
//
// Serializable types use value receivers for Size and Marshal and a pointer
// receiver for Unmarshal, so the interface is satisfied by pointer types
// for the mutable ones (var x structs.Int32; x.Unmarshal(b)).
package structs

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Serializable is a fixed-layout binary structure that can serialize itself
// to and from bytes. Size reports the wire size in bytes, which is constant
// for the fixed-size types and derived from the content for variable-size
// ones like NulTerminated.
type Serializable interface {
	Size() int
	Marshal() []byte
	Unmarshal(b []byte) error
}

// Int32 is an int32 serialized little-endian.
type Int32 int32

var _ Serializable = (*Int32)(nil)

// Size returns the wire size of the value.
func (n Int32) Size() int { return 4 }

// Marshal serializes the value little-endian.
func (n Int32) Marshal() []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, uint32(n))
	return b
}

// Unmarshal parses the leading bytes of b into the value.
func (n *Int32) Unmarshal(b []byte) error {
	if len(b) < 4 {
		return fmt.Errorf("structs: Int32 needs 4 bytes, got %d", len(b))
	}
	*n = Int32(int32(binary.LittleEndian.Uint32(b)))
	return nil
}

// Int64 is an int64 serialized little-endian.
type Int64 int64

var _ Serializable = (*Int64)(nil)

// Size returns the wire size of the value.
func (n Int64) Size() int { return 8 }

// Marshal serializes the value little-endian.
func (n Int64) Marshal() []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, uint64(n))
	return b
}

// Unmarshal parses the leading bytes of b into the value.
func (n *Int64) Unmarshal(b []byte) error {
	if len(b) < 8 {
		return fmt.Errorf("structs: Int64 needs 8 bytes, got %d", len(b))
	}
	*n = Int64(int64(binary.LittleEndian.Uint64(b)))
	return nil
}

// Uint32 is a uint32 serialized little-endian.
type Uint32 uint32

var _ Serializable = (*Uint32)(nil)

// Size returns the wire size of the value.
func (n Uint32) Size() int { return 4 }

// Marshal serializes the value little-endian.
func (n Uint32) Marshal() []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, uint32(n))
	return b
}

// Unmarshal parses the leading bytes of b into the value.
func (n *Uint32) Unmarshal(b []byte) error {
	if len(b) < 4 {
		return fmt.Errorf("structs: Uint32 needs 4 bytes, got %d", len(b))
	}
	*n = Uint32(binary.LittleEndian.Uint32(b))
	return nil
}

// Uint64 is a uint64 serialized little-endian.
type Uint64 uint64

var _ Serializable = (*Uint64)(nil)

// Size returns the wire size of the value.
func (n Uint64) Size() int { return 8 }

// Marshal serializes the value little-endian.
func (n Uint64) Marshal() []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, uint64(n))
	return b
}

// Unmarshal parses the leading bytes of b into the value.
func (n *Uint64) Unmarshal(b []byte) error {
	if len(b) < 8 {
		return fmt.Errorf("structs: Uint64 needs 8 bytes, got %d", len(b))
	}
	*n = Uint64(binary.LittleEndian.Uint64(b))
	return nil
}

// FixedBytes is a fixed-size byte buffer. Its size is fixed at
// construction and never changes afterward, which is what makes it
// serializable: Size is the construction size, Marshal copies out exactly
// that many bytes, and Unmarshal fills the buffer from the leading bytes of
// its input.
type FixedBytes struct {
	b []byte
}

var _ Serializable = (*FixedBytes)(nil)

// NewFixedBytes returns a zeroed fixed-size byte buffer.
func NewFixedBytes(n int) FixedBytes {
	if n < 0 {
		panic(fmt.Sprintf("structs: negative FixedBytes size %d", n))
	}
	return FixedBytes{b: make([]byte, n)}
}

// Size returns the fixed size of the buffer.
func (f FixedBytes) Size() int { return len(f.b) }

// Marshal returns a copy of the buffer contents.
func (f FixedBytes) Marshal() []byte {
	return bytes.Clone(f.b)
}

// Unmarshal copies the leading bytes of b into the buffer.
func (f *FixedBytes) Unmarshal(b []byte) error {
	if len(b) < len(f.b) {
		return fmt.Errorf("structs: FixedBytes needs %d bytes, got %d", len(f.b), len(b))
	}
	copy(f.b, b)
	return nil
}

// Bytes exposes the buffer for reading and writing in place.
func (f FixedBytes) Bytes() []byte { return f.b }

// NulTerminated is a string serialized with a trailing NUL byte.
type NulTerminated string

var _ Serializable = (*NulTerminated)(nil)

// Size returns the wire size: the string plus its NUL terminator.
func (n NulTerminated) Size() int { return len(n) + 1 }

// Marshal serializes the string with a trailing NUL byte.
func (n NulTerminated) Marshal() []byte {
	b := make([]byte, len(n)+1)
	copy(b, n)
	return b
}

// Unmarshal parses the NUL-terminated prefix of b: everything before the
// first NUL byte. It errors when b contains no NUL byte.
func (n *NulTerminated) Unmarshal(b []byte) error {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return fmt.Errorf("structs: NulTerminated has no NUL in %d bytes", len(b))
	}
	*n = NulTerminated(b[:i])
	return nil
}
