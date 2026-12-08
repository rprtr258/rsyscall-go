package inotify_test

import (
	"os"
	"testing"

	"integration/rsyscall"
	"integration/rsyscall/inotify"
)

// TestMain starts serving when this test binary is re-exec'd as a syscall
// server — its tests' thread servers are re-execs of this binary — after
// all package inits have registered their ops, and runs the tests
// otherwise.
func TestMain(m *testing.M) {
	rsyscall.ServeIfServer()
	os.Exit(m.Run())
}

// encodeEvent builds one struct inotify_event with nameLen bytes of name
// area after the 16-byte header.
func encodeEvent(wd int32, mask, cookie uint32, name string) []byte {
	buf := make([]byte, 16)
	buf[0] = byte(wd)
	buf[1] = byte(wd >> 8)
	buf[2] = byte(wd >> 16)
	buf[3] = byte(wd >> 24)
	putU32(buf[4:8], mask)
	putU32(buf[8:12], cookie)
	putU32(buf[12:16], uint32(len(name)))
	return append(buf, name...)
}

func putU32(dst []byte, v uint32) {
	for i := range 4 {
		dst[i] = byte(v >> (8 * i))
	}
}

func TestParseEventsEmpty(t *testing.T) {
	evs, err := inotify.ParseEvents(nil)
	if err != nil {
		t.Fatalf("empty buffer: %v", err)
	}
	if len(evs) != 0 {
		t.Fatalf("empty buffer: got %d events", len(evs))
	}
}

func TestParseEventsNames(t *testing.T) {
	// Two named events, NUL-padded to the wire alignment like the kernel
	// does, followed by a nameless overflow marker.
	buf := encodeEvent(1, inotify.IN_CREATE|inotify.IN_ISDIR, 0, "subdir\x00\x00\x00")
	buf = append(buf, encodeEvent(-1, inotify.IN_Q_OVERFLOW, 0, "")...)
	buf = append(buf, encodeEvent(2, inotify.IN_MOVED_FROM, 7, "a\x00\x00")...)
	buf = append(buf, encodeEvent(2, inotify.IN_MOVED_TO, 7, "b\x00")...)
	evs, err := inotify.ParseEvents(buf)
	if err != nil {
		t.Fatalf("parsing events: %v", err)
	}
	want := []inotify.Event{
		{Wd: 1, Mask: inotify.IN_CREATE | inotify.IN_ISDIR, Name: "subdir"},
		{Wd: -1, Mask: inotify.IN_Q_OVERFLOW},
		{Wd: 2, Mask: inotify.IN_MOVED_FROM, Cookie: 7, Name: "a"},
		{Wd: 2, Mask: inotify.IN_MOVED_TO, Cookie: 7, Name: "b"},
	}
	if len(evs) != len(want) {
		t.Fatalf("got %d events, want %d", len(evs), len(want))
	}
	for i, ev := range evs {
		if ev != want[i] {
			t.Fatalf("event %d: got %+v, want %+v", i, ev, want[i])
		}
	}
}

func TestParseEventsTruncated(t *testing.T) {
	buf := encodeEvent(1, inotify.IN_OPEN, 0, "a\x00\x00")
	if _, err := inotify.ParseEvents(buf[:12]); err == nil {
		t.Fatal("12-byte prefix parsed without error")
	}
	// A name length running past the buffer end is corrupt, not a name.
	bad := encodeEvent(1, inotify.IN_OPEN, 0, "a")
	bad[15] = 40 // claimed name length of 40 for a 19-byte buffer
	if _, err := inotify.ParseEvents(bad); err == nil {
		t.Fatal("name past the buffer end parsed without error")
	}
}
