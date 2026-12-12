package structs_test

import (
	"bytes"
	"testing"

	"integration/rsyscall/structs"
)

func TestInt32RoundTrip(t *testing.T) {
	var in structs.Int32 = -123456
	if size := in.Size(); size != 4 {
		t.Fatalf("Int32.Size() = %d, want 4", size)
	}
	b := in.Marshal()
	var out structs.Int32
	if err := out.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("round trip: got %d, want %d", out, in)
	}
}

func TestInt32UnmarshalShort(t *testing.T) {
	var out structs.Int32
	if err := out.Unmarshal([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error on short input")
	}
}

func TestInt64RoundTrip(t *testing.T) {
	var in structs.Int64 = -1 << 40
	if size := in.Size(); size != 8 {
		t.Fatalf("Int64.Size() = %d, want 8", size)
	}
	b := in.Marshal()
	var out structs.Int64
	if err := out.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("round trip: got %d, want %d", out, in)
	}
}

func TestUint32RoundTrip(t *testing.T) {
	var in structs.Uint32 = 0xDEADBEEF
	if size := in.Size(); size != 4 {
		t.Fatalf("Uint32.Size() = %d, want 4", size)
	}
	b := in.Marshal()
	if !bytes.Equal(b, []byte{0xEF, 0xBE, 0xAD, 0xDE}) {
		t.Fatalf("Uint32 not little-endian: % x", b)
	}
	var out structs.Uint32
	if err := out.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("round trip: got %d, want %d", out, in)
	}
}

func TestUint64RoundTrip(t *testing.T) {
	var in structs.Uint64 = 0x0102030405060708
	if size := in.Size(); size != 8 {
		t.Fatalf("Uint64.Size() = %d, want 8", size)
	}
	b := in.Marshal()
	if !bytes.Equal(b, []byte{8, 7, 6, 5, 4, 3, 2, 1}) {
		t.Fatalf("Uint64 not little-endian: % x", b)
	}
	var out structs.Uint64
	if err := out.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("round trip: got %d, want %d", out, in)
	}
}

func TestFixedBytes(t *testing.T) {
	fb := structs.NewFixedBytes(8)
	if fb.Size() != 8 {
		t.Fatalf("Size() = %d, want 8", fb.Size())
	}
	copy(fb.Bytes(), []byte("12345678"))
	b := fb.Marshal()
	if !bytes.Equal(b, []byte("12345678")) {
		t.Fatalf("Marshal: %q", b)
	}
	// Marshal must not expose the internal buffer.
	b[0] = 'X'
	if fb.Bytes()[0] != '1' {
		t.Fatal("Marshal aliased the internal buffer")
	}
	var out structs.FixedBytes = structs.NewFixedBytes(8)
	if err := out.Unmarshal([]byte("abcdefg")); err == nil {
		t.Fatal("expected error on short input")
	}
	if err := out.Unmarshal(append([]byte("abcdefgh"), 0)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), []byte("abcdefgh")) {
		t.Fatalf("Unmarshal: %q", out.Bytes())
	}
}

func TestNulTerminated(t *testing.T) {
	in := structs.NulTerminated("hello")
	if in.Size() != 6 {
		t.Fatalf("Size() = %d, want 6", in.Size())
	}
	b := in.Marshal()
	if !bytes.Equal(b, []byte("hello\x00")) {
		t.Fatalf("Marshal: %q", b)
	}
	var out structs.NulTerminated
	if err := out.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("round trip: got %q, want %q", out, in)
	}
}

func TestNulTerminatedUnmarshalTakesPrefix(t *testing.T) {
	var out structs.NulTerminated
	if err := out.Unmarshal([]byte("ab\x00cd\x00")); err != nil {
		t.Fatal(err)
	}
	if out != "ab" {
		t.Fatalf("got %q, want %q", out, "ab")
	}
}

func TestNulTerminatedUnmarshalNoNul(t *testing.T) {
	var out structs.NulTerminated
	if err := out.Unmarshal([]byte("abcd")); err == nil {
		t.Fatal("expected error without a NUL terminator")
	}
}
