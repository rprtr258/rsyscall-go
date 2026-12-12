package fcntlstat

import (
	"bytes"
	"errors"
	"os"
	"syscall"
	"testing"

	"integration/rsyscall"
)

// TestMain starts serving when this test binary is re-exec'd as a syscall
// server — the tests' thread servers are re-execs of this binary, whose
// package init registered ops 0x20–0x27 — and runs the tests otherwise.
func TestMain(m *testing.M) {
	rsyscall.ServeIfServer()
	os.Exit(m.Run())
}

// TestOpNumbersMatchDesign pins the op numbers to design.md's registry
// rows for fcntlstat; RegisterOp panics on drift at registration time,
// this documents the pins in the same order.
func TestOpNumbersMatchDesign(t *testing.T) {
	for op, want := range map[byte]byte{
		OpFcntlFd:   0x20,
		OpFcntlFl:   0x21,
		OpFlock:     0x22,
		OpFstat:     0x23,
		OpFstatat:   0x24,
		OpTcgetattr: 0x25,
		OpTcsetattr: 0x26,
		OpSysinfo:   0x27,
	} {
		if op != want {
			t.Fatalf("op %#02x does not match design.md value %#02x", op, want)
		}
	}
}

// TestStatSerialization checks the StatResult wire format round-trips and
// rejects short input.
func TestStatSerialization(t *testing.T) {
	want := StatResult{
		Dev:     0x1122334455667788,
		Ino:     42,
		Nlink:   3,
		Mode:    syscall.S_IFREG | 0o644,
		Uid:     1000,
		Gid:     100,
		Rdev:    0,
		Size:    123456,
		Blksize: 4096,
		Blocks:  256,
		Atim:    syscall.Timespec{Sec: 1700000000, Nsec: 12},
		Mtim:    syscall.Timespec{Sec: 1700000001, Nsec: 34},
		Ctim:    syscall.Timespec{Sec: 1700000002, Nsec: 56},
	}
	var got StatResult
	if err := got.Unmarshal(want.Marshal()); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got != want {
		t.Fatalf("round-trip: got %+v, want %+v", got, want)
	}
	if err := got.Unmarshal(want.Marshal()[:statWireSize-1]); err == nil {
		t.Fatal("short input accepted")
	}
}

// TestTermiosSerialization checks the Termios wire format round-trips.
func TestTermiosSerialization(t *testing.T) {
	want := Termios{
		Iflag:  ICRNL,
		Oflag:  OPOST,
		Cflag:  CS8 | CREAD | CLOCAL,
		Lflag:  ISIG | ICANON | ECHO,
		Line:   7,
		Ispeed: 38400,
		Ospeed: 38400,
	}
	want.Cc[VMIN] = 1
	want.Cc[VTIME] = 0
	want.Cc[3] = 0x1b
	var got Termios
	if err := got.Unmarshal(want.Marshal()); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got != want {
		t.Fatalf("round-trip: got %+v, want %+v", got, want)
	}
	if err := got.Unmarshal(want.Marshal()[:termiosWireSize-1]); err == nil {
		t.Fatal("short input accepted")
	}
}

// TestSysinfoSerialization checks the SysinfoResult wire format
// round-trips.
func TestSysinfoSerialization(t *testing.T) {
	want := SysinfoResult{
		Uptime:    987654,
		Loads:     [3]uint64{100, 200, 300},
		Totalram:  1 << 40,
		Freeram:   1 << 30,
		Sharedram: 12,
		Bufferram: 34,
		Totalswap: 1 << 33,
		Freeswap:  1 << 28,
		Procs:     42,
		Totalhigh: 0,
		Freehigh:  0,
		Unit:      1,
	}
	var got SysinfoResult
	if err := got.Unmarshal(want.Marshal()); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got != want {
		t.Fatalf("round-trip: got %+v, want %+v", got, want)
	}
	if err := got.Unmarshal(want.Marshal()[:sysinfoWireSize-1]); err == nil {
		t.Fatal("short input accepted")
	}
}

// TestHandlerPayloadValidation checks each handler rejects wrong-shaped
// payloads with EINVAL before touching any fd.
func TestHandlerPayloadValidation(t *testing.T) {
	cases := []struct {
		name    string
		handler rsyscall.OpHandler
		payload []byte
	}{
		{"fcntl-fd", handleFcntlFd, []byte{0, 0, 0}},
		{"fcntl-fl", handleFcntlFl, []byte{0, 0, 0}},
		{"flock", handleFlock, []byte{1, 2, 3}},
		{"fstat", handleFstat, []byte{1, 2, 3}},
		{"fstatat", handleFstatat, []byte{'p', 'a', 't', 'h'}}, // no NUL
		{"fstatat-flags", handleFstatat, []byte{'p', 0, 1}},    // truncated flags
		{"tcgetattr", handleTcgetattr, []byte{1}},
		{"tcsetattr", handleTcsetattr, bytes.Repeat([]byte{0}, 8)},
		{"sysinfo", handleSysinfo, []byte{0}},
	}
	for _, c := range cases {
		_, _, errno := c.handler(nil, c.payload, nil)
		if errno != int32(syscall.EINVAL) {
			t.Errorf("%s: got errno %d, want EINVAL", c.name, errno)
		}
	}
}

// TestClosedHandleErrors checks every fcntlstat entry point fails a closed
// handle with ErrClosedHandle instead of sending ops for a dead fd.
func TestClosedHandle(t *testing.T) {
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Fatalf("open /dev/null: %v", err)
	}
	defer f.Close()
	fd := rsyscall.LocalThread.InheritFD(int(f.Fd()))
	if err := fd.Close(); err != nil {
		t.Fatalf("closing handle: %v", err)
	}
	if _, err := FcntlGetFd(fd); !errors.Is(err, rsyscall.ErrClosedHandle) {
		t.Errorf("FcntlGetFd: got %v, want ErrClosedHandle", err)
	}
	if err := FcntlSetFd(fd, FD_CLOEXEC); !errors.Is(err, rsyscall.ErrClosedHandle) {
		t.Errorf("FcntlSetFd: got %v, want ErrClosedHandle", err)
	}
	if _, err := FcntlGetFl(fd); !errors.Is(err, rsyscall.ErrClosedHandle) {
		t.Errorf("FcntlGetFl: got %v, want ErrClosedHandle", err)
	}
	if err := FcntlSetFl(fd, O_NONBLOCK); !errors.Is(err, rsyscall.ErrClosedHandle) {
		t.Errorf("FcntlSetFl: got %v, want ErrClosedHandle", err)
	}
	if err := Flock(fd, LOCK_EX); !errors.Is(err, rsyscall.ErrClosedHandle) {
		t.Errorf("Flock: got %v, want ErrClosedHandle", err)
	}
	if _, err := Fstat(fd); !errors.Is(err, rsyscall.ErrClosedHandle) {
		t.Errorf("Fstat: got %v, want ErrClosedHandle", err)
	}
	if _, err := Tcgetattr(fd); !errors.Is(err, rsyscall.ErrClosedHandle) {
		t.Errorf("Tcgetattr: got %v, want ErrClosedHandle", err)
	}
}
