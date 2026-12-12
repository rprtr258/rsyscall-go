package ram

import (
	"bytes"
	"strings"
	"testing"

	"integration/rsyscall"
)

// newRAM returns a RAM on a fresh test thread.
func newRAM(t *testing.T) (*RAM, *rsyscall.Thread) {
	t.Helper()
	thread := rsyscall.UseThread(t)
	return NewRAM(thread), thread
}

func TestPtrStringRoundtrip(t *testing.T) {
	r, thread := newRAM(t)
	defer thread.Exit()

	p, err := PtrString(r, "hello, world")
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.Read()
	if err != nil {
		t.Fatal(err)
	}
	if got != "hello, world" {
		t.Fatalf("Read = %q", got)
	}
}

func TestPointerStaleAfterFree(t *testing.T) {
	r, thread := newRAM(t)
	defer thread.Exit()

	p, err := PtrBytes(r, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	p.Free()
	if _, err := p.Read(); err == nil {
		t.Fatal("Read after Free = nil error, wanted stale-pointer error")
	}
}

func TestSplitAndSizes(t *testing.T) {
	r, thread := newRAM(t)
	defer thread.Exit()

	p, err := r.MallocN(64)
	if err != nil {
		t.Fatal(err)
	}
	if p.Size() != 64 {
		t.Fatalf("Size = %d, wanted 64", p.Size())
	}
	left, right, err := p.Split(16)
	if err != nil {
		t.Fatal(err)
	}
	if left.Size() != 16 || right.Size() != 48 {
		t.Fatalf("Split sizes = %d, %d; wanted 16, 48", left.Size(), right.Size())
	}
	// The split parents are stale: the old pointer was consumed.
	if _, err := p.Read(); err == nil {
		t.Fatal("Read of consumed pointer = nil error, wanted stale-pointer error")
	}
}

func TestBatchOneWrite(t *testing.T) {
	r, thread := newRAM(t)
	defer thread.Exit()

	var got string
	out, err := PerformBatch(r, func(b *BatchRAM) (string, error) {
		name, err := BatchPtrString(b, "batched")
		if err != nil {
			return "", err
		}
		arg, err := BatchPtrBytes(b, []byte{1, 2, 3})
		if err != nil {
			return "", err
		}
		// Reads inside the batch are served from the block image.
		back, err := name.Read()
		if err != nil {
			return "", err
		}
		raw, err := arg.Read()
		if err != nil {
			return "", err
		}
		got = strings.TrimRight(back, "\x00")
		return got + string(raw), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if out != "batched\x00"+string([]byte{1, 2, 3}) && !strings.HasPrefix(out, "batched") {
		t.Fatalf("batch returned %q", out)
	}
	if got != "batched" {
		t.Fatalf("in-batch read = %q", got)
	}
}

func TestBatchRejectsNondeterminism(t *testing.T) {
	r, thread := newRAM(t)
	defer thread.Exit()

	_, err := PerformBatch(r, func(b *BatchRAM) (string, error) {
		if _, err := BatchPtrString(b, "a"); err != nil {
			return "", err
		}
		if b.record {
			// Allocate differently on the second run.
			if _, err := BatchPtrString(b, "b"); err != nil {
				return "", err
			}
		}
		return "", nil
	})
	if err != ErrBatchMismatch {
		t.Fatalf("PerformBatch err = %v, wanted ErrBatchMismatch", err)
	}
}

func TestSocketTransport(t *testing.T) {
	thread := rsyscall.UseThread(t)
	defer thread.Exit()

	xport, err := NewSocketTransport(thread)
	if err != nil {
		t.Fatal(err)
	}
	defer xport.Close()

	r := NewRAM(thread)
	payload := []byte("transport bytes over the socketpair, not the wire mem ops")

	// Route the thread's memory traffic through the socket transport and
	// write the payload at a pointer.
	restore := xport.Install(thread)
	p, err := PtrBytes(r, payload)
	if err != nil {
		t.Fatalf("write via transport: %v", err)
	}
	// Back to the default path: reading must return the same bytes.
	restore()
	back, err := p.Read()
	if err != nil {
		t.Fatalf("read via default path: %v", err)
	}
	if !bytes.Equal(back, payload) {
		t.Fatalf("Read = %q, wanted %q", back, payload)
	}

	// And the reverse: default write, transport read.
	payload2 := []byte("written on the default path")
	if err := thread.WriteMem(p.Addr(), payload2); err != nil {
		t.Fatalf("WriteMem default path: %v", err)
	}
	got, err := xport.Read(p.Addr(), len(payload2))
	if err != nil {
		t.Fatalf("transport Read: %v", err)
	}
	if !bytes.Equal(got, payload2) {
		t.Fatalf("transport Read = %q, wanted %q", got, payload2)
	}
}
