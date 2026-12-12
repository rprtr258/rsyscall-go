package epoll_test

import (
	"os"
	"syscall"
	"testing"

	"integration/rsyscall"
	"integration/rsyscall/epoll"
	"integration/rsyscall/socket"
	"integration/rsyscall/structs"
)

func testThread(t *testing.T) *rsyscall.Thread {
	t.Helper()
	return rsyscall.UseThread(t)
}

// TestEpollWaitsReadable registers one end of a socketpair and checks that
// writing to the other end delivers EventIn, and that AsyncFD.Read picks
// the bytes up.
func TestEpollWaitsReadable(t *testing.T) {
	for name, thread := range map[string]*rsyscall.Thread{
		"local":  rsyscall.LocalThread,
		"remote": testThread(t),
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := socket.Socketpair(thread, structs.AF_UNIX, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socketpair: %v", err)
			}
			t.Cleanup(func() { conn.A.Close(); conn.B.Close() })

			e, err := epoll.NewEpoller(thread)
			if err != nil {
				t.Fatalf("NewEpoller: %v", err)
			}
			t.Cleanup(e.Stop)

			afd, err := e.Add(conn.B, epoll.EventIn)
			if err != nil {
				t.Fatalf("Add: %v", err)
			}
			t.Cleanup(func() { afd.Close() })

			// Nothing to read yet: a short readiness wait must time out.
			select {
			case <-afd.Wait(epoll.EventIn):
				t.Fatal("readable before any write")
			default:
			}

			if _, err := socket.Sendto(conn.A, []byte("ping"), 0, nil); err != nil {
				t.Fatalf("write: %v", err)
			}
			got := <-afd.Wait(epoll.EventIn)
			if got&epoll.EventIn == 0 {
				t.Fatalf("event mask %#x without EventIn", got)
			}
			data, err := afd.Read(16)
			if err != nil || string(data) != "ping" {
				t.Fatalf("AsyncFD.Read = %q, %v", data, err)
			}
		})
	}
}

// TestAsyncFDWriteWaitsWritable registers a fresh socketpair end for
// EventOut, which fires immediately, and writes through the AsyncFD.
func TestAsyncFDWriteWaitsWritable(t *testing.T) {
	for name, thread := range map[string]*rsyscall.Thread{
		"local":  rsyscall.LocalThread,
		"remote": testThread(t),
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := socket.Socketpair(thread, structs.AF_UNIX, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socketpair: %v", err)
			}
			t.Cleanup(func() { conn.A.Close(); conn.B.Close() })

			e, err := epoll.NewEpoller(thread)
			if err != nil {
				t.Fatalf("NewEpoller: %v", err)
			}
			t.Cleanup(e.Stop)

			aafd, err := e.Add(conn.A, epoll.EventOut)
			if err != nil {
				t.Fatalf("Add: %v", err)
			}
			t.Cleanup(func() { aafd.Close() })
			bafd, err := e.Add(conn.B, epoll.EventIn)
			if err != nil {
				t.Fatalf("Add: %v", err)
			}
			t.Cleanup(func() { bafd.Close() })

			n, err := aafd.Write([]byte("out-bound"))
			if err != nil || n != len("out-bound") {
				t.Fatalf("AsyncFD.Write = %d, %v", n, err)
			}
			data, err := bafd.Read(16)
			if err != nil || string(data) != "out-bound" {
				t.Fatalf("peer read = %q, %v", data, err)
			}
		})
	}
}

// TestEpollRdhupFiresOnPeerClose registers one end for read events and
// closes the peer: the half-close must surface through WaitForRdhup.
func TestEpollRdhupFiresOnPeerClose(t *testing.T) {
	for name, thread := range map[string]*rsyscall.Thread{
		"local":  rsyscall.LocalThread,
		"remote": testThread(t),
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := socket.Socketpair(thread, structs.AF_UNIX, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socketpair: %v", err)
			}
			t.Cleanup(func() { conn.B.Close() })

			e, err := epoll.NewEpoller(thread)
			if err != nil {
				t.Fatalf("NewEpoller: %v", err)
			}
			t.Cleanup(e.Stop)

			afd, err := e.Add(conn.B, epoll.EventIn|epoll.EventRdhup)
			if err != nil {
				t.Fatalf("Add: %v", err)
			}
			t.Cleanup(func() { afd.Close() })

			if err := conn.A.Close(); err != nil {
				t.Fatalf("closing peer: %v", err)
			}
			<-afd.WaitForRdhup()
		})
	}
}

// TestEpollAcceptWaitsReadable listens and connects one socket locally in
// the thread, then accepts through the AsyncFD.
func TestEpollAcceptWaitsReadable(t *testing.T) {
	for name, thread := range map[string]*rsyscall.Thread{
		"local":  rsyscall.LocalThread,
		"remote": testThread(t),
	} {
		t.Run(name, func(t *testing.T) {
			dir, err := thread.Mkdtemp()
			if err != nil {
				t.Fatalf("mkdtemp: %v", err)
			}
			path := dir.Join("epoll-accept.sock")
			ln, err := socket.Socket(thread, structs.AF_UNIX, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socket: %v", err)
			}
			t.Cleanup(func() { ln.Close() })
			if err := socket.Bind(ln, &structs.SockaddrUn{Path: string(path)}); err != nil {
				t.Fatalf("bind: %v", err)
			}
			if err := socket.Listen(ln, 5); err != nil {
				t.Fatalf("listen: %v", err)
			}

			e, err := epoll.NewEpoller(thread)
			if err != nil {
				t.Fatalf("NewEpoller: %v", err)
			}
			t.Cleanup(e.Stop)
			lfd, err := e.Add(ln, epoll.EventIn)
			if err != nil {
				t.Fatalf("Add: %v", err)
			}
			t.Cleanup(func() { lfd.Close() })

			// A client connects from this process.
			cfd, err := unixConnectLocal(string(path))
			if err != nil {
				t.Fatalf("local connect: %v", err)
			}
			t.Cleanup(func() { cfd.Close() })

			newFD, _, err := lfd.Accept()
			if err != nil {
				t.Fatalf("Accept: %v", err)
			}
			t.Cleanup(func() { newFD.Close() })
			// Wrap the accepted fd like the rsyscall accept flow does.
			nafd, err := e.MakeNewAfd(newFD, epoll.EventIn)
			if err != nil {
				t.Fatalf("MakeNewAfd: %v", err)
			}
			t.Cleanup(func() { nafd.Close() })
			if _, err := cfd.Write([]byte("hi")); err != nil {
				t.Fatalf("client write: %v", err)
			}
			data, err := nafd.Read(8)
			if err != nil || string(data) != "hi" {
				t.Fatalf("accepted fd read = %q, %v", data, err)
			}
		})
	}
}

// TestEpollStopEndsDelivery checks that Stop unblocks Wait and delivers no
// further events.
func TestEpollStopEndsDelivery(t *testing.T) {
	thread := testThread(t)
	conn, err := socket.Socketpair(thread, structs.AF_UNIX, structs.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	t.Cleanup(func() { conn.A.Close(); conn.B.Close() })
	e, err := epoll.NewEpoller(thread)
	if err != nil {
		t.Fatalf("NewEpoller: %v", err)
	}
	afd, err := e.Add(conn.B, epoll.EventIn)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	e.Stop()
	// After Stop the Wait channel closes promptly.
	<-afd.Wait(epoll.EventIn)
}

// unixConnect connects a fresh unix-socket client from this process to a
// listening socket in the thread; the accepted side is taken by Accept.
func unixConnectLocal(path string) (*os.File, error) {
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, err
	}
	sa := &syscall.SockaddrUnix{Name: path}
	if err := syscall.Connect(fd, sa); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "epoll-test-client"), nil
}
