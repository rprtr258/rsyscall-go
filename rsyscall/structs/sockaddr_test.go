package structs_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"integration/rsyscall/structs"
)

func TestSockaddrInMarshal(t *testing.T) {
	sa := structs.SockaddrIn{Port: 8080, IP: [4]byte{127, 0, 0, 1}}
	if sa.Size() != 16 {
		t.Fatalf("Size() = %d, want 16", sa.Size())
	}
	if sa.Family() != structs.AF_INET {
		t.Fatalf("Family() = %v, want AF_INET", sa.Family())
	}
	b := sa.Marshal()
	want := []byte{
		0x02, 0x00, // family AF_INET, little-endian
		0x1F, 0x90, // port 8080, big-endian
		127, 0, 0, 1, // address
		0, 0, 0, 0, 0, 0, 0, 0, // padding
	}
	if !bytes.Equal(b, want) {
		t.Fatalf("Marshal: % x, want % x", b, want)
	}
}

func TestSockaddrInRoundTrip(t *testing.T) {
	in := structs.SockaddrIn{Port: 54321, IP: [4]byte{192, 168, 1, 10}}
	var out structs.SockaddrIn
	if err := out.Unmarshal(in.Marshal()); err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("round trip: got %+v, want %+v", out, in)
	}
}

func TestSockaddrInUnmarshalWrongFamily(t *testing.T) {
	var out structs.SockaddrIn
	b := structs.SockaddrIn{}.Marshal()
	b[0] = 1
	if err := out.Unmarshal(b); err == nil {
		t.Fatal("expected error on wrong family")
	}
}

func TestSockaddrInUnmarshalShort(t *testing.T) {
	var out structs.SockaddrIn
	if err := out.Unmarshal([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error on short input")
	}
}

func TestSockaddrUnMarshal(t *testing.T) {
	sa := structs.SockaddrUn{Path: "/tmp/sock"}
	if sa.Size() != 110 {
		t.Fatalf("Size() = %d, want 110", sa.Size())
	}
	if sa.Family() != structs.AF_UNIX {
		t.Fatalf("Family() = %v, want AF_UNIX", sa.Family())
	}
	b := sa.Marshal()
	if got := binary.LittleEndian.Uint16(b[0:2]); got != uint16(structs.AF_UNIX) {
		t.Fatalf("family: got %d, want %d", got, structs.AF_UNIX)
	}
	if !bytes.Equal(b[2:12], []byte("/tmp/sock\x00")) {
		t.Fatalf("path: %q", b[2:20])
	}
	for i, c := range b[12:] {
		if c != 0 {
			t.Fatalf("expected zero padding at %d, got %#02x", 12+i, c)
		}
	}
}

func TestSockaddrUnRoundTrip(t *testing.T) {
	in := structs.SockaddrUn{Path: "/tmp/some/socket"}
	var out structs.SockaddrUn
	if err := out.Unmarshal(in.Marshal()); err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("round trip: got %+v, want %+v", out, in)
	}
}

func TestSockaddrUnMarshalTruncatesLongPath(t *testing.T) {
	long := make([]byte, 200)
	for i := range long {
		long[i] = 'a'
	}
	sa := structs.SockaddrUn{Path: string(long)}
	b := sa.Marshal()
	if len(b) != 110 {
		t.Fatalf("Marshal length = %d, want 110", len(b))
	}
	// sun_path holds at most 107 bytes plus the NUL terminator.
	if b[109] != 0 {
		t.Fatal("long path not NUL terminated")
	}
}
