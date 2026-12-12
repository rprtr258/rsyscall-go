package rsyscall_test

import (
	"bytes"
	"errors"
	"syscall"
	"testing"

	"integration/rsyscall"
)

func TestPointerLocalRoundtrip(t *testing.T) {
	p, err := rsyscall.LocalThread.Malloc(16)
	if err != nil {
		t.Fatalf("malloc: %v", err)
	}
	if err := p.Write([]byte("roundtrip local")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := p.Read(15)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, []byte("roundtrip local")) {
		t.Fatalf("read: got %q", got)
	}
	// The same bounds check guards the local direct-copy path.
	if err := p.Write(make([]byte, 17)); !errors.Is(err, syscall.EFAULT) {
		t.Fatalf("write past size: got %v, want EFAULT", err)
	}
}

func TestPointerRemoteRoundtrip(t *testing.T) {
	thread := rsyscall.UseThread(t)
	first, err := thread.Malloc(12)
	if err != nil {
		t.Fatalf("first malloc: %v", err)
	}
	second, err := thread.Malloc(12)
	if err != nil {
		t.Fatalf("second malloc: %v", err)
	}
	if err := first.Write([]byte("hello first ")); err != nil {
		t.Fatalf("write first: %v", err)
	}
	if err := second.Write([]byte("hello second")); err != nil {
		t.Fatalf("write second: %v", err)
	}
	// Reading one back must not have clobbered the other: allocations are
	// adjacent in the bump allocator, so overlap would show here.
	for _, tc := range []struct {
		p    *rsyscall.Pointer
		want string
	}{
		{first, "hello first "},
		{second, "hello second"},
	} {
		got, err := tc.p.Read(len(tc.want))
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if !bytes.Equal(got, []byte(tc.want)) {
			t.Fatalf("read: got %q, want %q", got, tc.want)
		}
	}
}

func TestPointerChunkedTransfer(t *testing.T) {
	thread := rsyscall.UseThread(t)
	// 256 KiB exceeds one ~64 KiB wire chunk several times over, in both
	// directions.
	data := make([]byte, 256<<10)
	for i := range data {
		data[i] = byte(i)
	}
	p, err := thread.Malloc(len(data))
	if err != nil {
		t.Fatalf("malloc: %v", err)
	}
	if err := p.Write(data); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := p.Read(len(data))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("chunked pointer transfer mismatch")
	}
	// A shorter read returns the prefix already written.
	head, err := p.Read(5)
	if err != nil {
		t.Fatalf("prefix read: %v", err)
	}
	if !bytes.Equal(head, data[:5]) {
		t.Fatalf("prefix read: got %v", head)
	}
}

func TestPointerArenaGrowsAcrossChunks(t *testing.T) {
	thread := rsyscall.UseThread(t)
	// Two allocations that cannot share one 1 MiB chunk force the
	// allocator to map a second one.
	sizes := []int{512 << 10, 600 << 10}
	ptrs := make([]*rsyscall.Pointer, len(sizes))
	for i, n := range sizes {
		p, err := thread.Malloc(n)
		if err != nil {
			t.Fatalf("malloc %d: %v", i, err)
		}
		ptrs[i] = p
	}
	for i, p := range ptrs {
		if err := p.Write(bytes.Repeat([]byte{byte(i + 1)}, sizes[i])); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	for i, p := range ptrs {
		got, err := p.Read(sizes[i])
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if !bytes.Equal(got, bytes.Repeat([]byte{byte(i + 1)}, sizes[i])) {
			t.Fatalf("read %d: chunk growth clobbered the allocation", i)
		}
	}
}

func TestPointerOutOfBounds(t *testing.T) {
	thread := rsyscall.UseThread(t)
	p, err := thread.Malloc(8)
	if err != nil {
		t.Fatalf("malloc: %v", err)
	}
	// Overruns must fail before touching the wire: the bump allocator
	// places allocations adjacently, so a spilled write would corrupt a
	// neighbor instead of faulting.
	if err := p.Write(make([]byte, 9)); !errors.Is(err, syscall.EFAULT) {
		t.Fatalf("write past size: got %v, want EFAULT", err)
	}
	if _, err := p.Read(9); !errors.Is(err, syscall.EFAULT) {
		t.Fatalf("read past size: got %v, want EFAULT", err)
	}
	// In-bounds use still works after the failed attempts.
	if err := p.Write([]byte("still ok")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got, err := p.Read(8); err != nil || string(got) != "still ok" {
		t.Fatalf("read after failed bounds: got %q, %v", got, err)
	}
}

func TestPointerInvalidAfterExec(t *testing.T) {
	thread := rsyscall.UseThread(t)
	p, err := thread.Malloc(8)
	if err != nil {
		t.Fatalf("malloc: %v", err)
	}
	if _, err := thread.Exec(rsyscall.Command{Path: "/bin/sh", Args: []string{"-c", "exit 0"}}); err != nil {
		t.Fatalf("exec: %v", err)
	}
	if err := p.Write([]byte("dead")); !errors.Is(err, rsyscall.ErrStalePointer) {
		t.Fatalf("write after exec: got %v, want ErrStalePointer", err)
	}
	if _, err := p.Read(4); !errors.Is(err, rsyscall.ErrStalePointer) {
		t.Fatalf("read after exec: got %v, want ErrStalePointer", err)
	}
	// The arena died with the exec'd program, so new allocations fail too.
	if _, err := thread.Malloc(8); err == nil {
		t.Fatal("malloc after exec: expected an error")
	}
}
