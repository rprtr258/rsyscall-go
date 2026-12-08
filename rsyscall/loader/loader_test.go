package loader

import (
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"integration/rsyscall"
)

func TestMain(m *testing.M) {
	// Test binaries double as servers in other packages' tests when re-exec'd
	// with a serve flag; without this the re-executed binary would rerun the
	// whole suite and fork-bomb.
	rsyscall.ServeIfServer()
	os.Exit(m.Run())
}

func TestLookupLocal(t *testing.T) {
	l := NewLoader(rsyscall.LocalThread)
	fn, err := l.Lookup(FnServer)
	if err != nil {
		t.Fatalf("Lookup(%s): %v", FnServer, err)
	}
	if fn.Name != FnServer {
		t.Fatalf("Name = %q", fn.Name)
	}
	if _, err := l.Lookup("not_a_function"); err == nil {
		t.Fatal("Lookup(bogus) = nil error, wanted ErrUnknownFunction")
	}
}

func TestLookupRemote(t *testing.T) {
	thread := rsyscall.UseThread(t)
	defer thread.Exit()
	l := NewLoader(thread)
	for _, name := range knownFunctions {
		if _, err := l.Lookup(name); err != nil {
			t.Fatalf("Lookup(%s) through a thread: %v", name, err)
		}
	}
	if _, err := l.Lookup("nope"); err == nil {
		t.Fatal("Lookup(nope) through a thread = nil error")
	}
}

func TestTrampolineSer(t *testing.T) {
	ser := TrampolineSer{}
	in := Trampoline{Function: FnTrampoline, Args: [6]uint64{1, 2, 3, 4, 5, 6}}
	b, err := ser.ToBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != ser.Size(in) {
		t.Fatalf("Size = %d, wire = %d", ser.Size(in), len(b))
	}
	out, err := ser.FromBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("roundtrip = %+v, wanted %+v", out, in)
	}
}

func TestFutexLocal(t *testing.T) {
	word := mmapFutexWord(t)
	*word = 0
	go func() {
		time.Sleep(20 * time.Millisecond)
		FutexWake(rsyscall.LocalThread, uintptr(unsafe.Pointer(word)), 1)
	}()
	start := time.Now()
	if err := FutexWait(rsyscall.LocalThread, uintptr(unsafe.Pointer(word)), 0, 2*time.Second); err != nil {
		t.Fatalf("FutexWait: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("FutexWait blocked despite the wake")
	}
}

func TestFutexTimeout(t *testing.T) {
	word := mmapFutexWord(t)
	*word = 7 // nobody will wake this
	if err := FutexWait(rsyscall.LocalThread, uintptr(unsafe.Pointer(word)), 7, 30*time.Millisecond); err != nil {
		t.Fatalf("FutexWait timeout: %v", err)
	}
}

// mmapFutexWord maps one page for a futex word.
func mmapFutexWord(t *testing.T) *uint32 {
	t.Helper()
	data, err := syscall.Mmap(-1, 0, 8, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS)
	if err != nil {
		t.Fatal(err)
	}
	return (*uint32)(unsafe.Pointer(&data[0]))
}
