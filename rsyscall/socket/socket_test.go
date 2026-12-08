package socket_test

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"integration/rsyscall"
	"integration/rsyscall/socket"
	"integration/rsyscall/structs"
)

// TestMain starts serving when this test binary is re-exec'd as a syscall
// server — the tests' thread servers are re-execs of this binary — after
// all package inits have registered their ops, and runs the tests
// otherwise.
func TestMain(m *testing.M) {
	rsyscall.ServeIfServer()
	os.Exit(m.Run())
}

// threads names the thread kinds the tests run on: the local thread and a
// cloned server thread.
func threads(t *testing.T) map[string]*rsyscall.Thread {
	return map[string]*rsyscall.Thread{
		"local":  rsyscall.LocalThread,
		"remote": rsyscall.UseThread(t),
	}
}

// assertSockaddrInet checks that sa is the given IPv4 address.
func assertSockaddrInet(t *testing.T, sa structs.Sockaddr, wantPort uint16) *structs.SockaddrIn {
	t.Helper()
	in, ok := sa.(*structs.SockaddrIn)
	if !ok {
		t.Fatalf("address is %T, want *structs.SockaddrIn", sa)
	}
	if in.IP != [4]byte{127, 0, 0, 1} {
		t.Fatalf("IP = %q, want 127.0.0.1", in.IP)
	}
	if wantPort != 0 && in.Port != wantPort {
		t.Fatalf("port = %d, want %d", in.Port, wantPort)
	}
	return in
}

func TestSocketAndClose(t *testing.T) {
	for name, thread := range threads(t) {
		t.Run(name, func(t *testing.T) {
			fd, err := socket.Socket(thread, structs.AF_INET, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socket: %v", err)
			}
			if err := fd.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			if _, err := fd.Near(); !errors.Is(err, rsyscall.ErrClosedHandle) {
				t.Fatalf("Near after close: got %v, want ErrClosedHandle", err)
			}
			if err := fd.Close(); err != nil {
				t.Fatalf("idempotent close: %v", err)
			}
		})
	}
}

func TestSocketBadDomain(t *testing.T) {
	for name, thread := range threads(t) {
		t.Run(name, func(t *testing.T) {
			if _, err := socket.Socket(thread, structs.AddressFamily(999), structs.SOCK_STREAM, 0); !errors.Is(err, syscall.EAFNOSUPPORT) {
				t.Fatalf("socket with bad domain: got %v, want EAFNOSUPPORT", err)
			}
		})
	}
}

func TestSocketpairRoundtrip(t *testing.T) {
	for name, thread := range threads(t) {
		t.Run(name, func(t *testing.T) {
			conn, err := socket.Socketpair(thread, structs.AF_UNIX, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socketpair: %v", err)
			}
			defer conn.A.Close()
			defer conn.B.Close()
			if n, err := socket.Sendto(conn.A, []byte("ping"), 0, nil); err != nil || n != 4 {
				t.Fatalf("sendto: %d, %v", n, err)
			}
			buf := make([]byte, 16)
			n, _, err := socket.Recvfrom(conn.B, buf, 0)
			if err != nil || n != 4 || string(buf[:n]) != "ping" {
				t.Fatalf("recvfrom: %d, %q, %v", n, buf[:n], err)
			}
			// The reverse direction through the same pair.
			if n, err := socket.Sendto(conn.B, []byte("pong!"), 0, nil); err != nil || n != 5 {
				t.Fatalf("sendto reverse: %d, %v", n, err)
			}
			n, _, err = socket.Recvfrom(conn.A, buf, 0)
			if err != nil || n != 5 || string(buf[:n]) != "pong!" {
				t.Fatalf("recvfrom reverse: %d, %q, %v", n, buf[:n], err)
			}
		})
	}
}

func TestOpenChannels(t *testing.T) {
	for name, thread := range threads(t) {
		t.Run(name, func(t *testing.T) {
			channels, err := socket.OpenChannels(thread, 3)
			if err != nil {
				t.Fatalf("OpenChannels: %v", err)
			}
			if len(channels) != 3 {
				t.Fatalf("got %d channels, want 3", len(channels))
			}
			for i, conn := range channels {
				if conn.A == nil || conn.B == nil {
					t.Fatalf("channel %d has a nil end", i)
				}
				// Each channel carries its own data.
				msg := []byte{byte(i), 'x'}
				if _, err := socket.Sendto(conn.A, msg, 0, nil); err != nil {
					t.Fatalf("channel %d sendto: %v", i, err)
				}
				buf := make([]byte, 8)
				n, _, err := socket.Recvfrom(conn.B, buf, 0)
				if err != nil || n != 2 || buf[0] != byte(i) {
					t.Fatalf("channel %d recvfrom: %d, %v", i, n, err)
				}
			}
			for _, conn := range channels {
				conn.A.Close()
				conn.B.Close()
			}
		})
	}
}

func TestTCPListenAcceptConnect(t *testing.T) {
	for name, thread := range threads(t) {
		t.Run(name, func(t *testing.T) {
			ln, err := socket.Socket(thread, structs.AF_INET, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socket: %v", err)
			}
			defer ln.Close()
			if err := socket.Bind(ln, &structs.SockaddrIn{Port: 0, IP: [4]byte{127, 0, 0, 1}}); err != nil {
				t.Fatalf("bind: %v", err)
			}
			if err := socket.Listen(ln, 16); err != nil {
				t.Fatalf("listen: %v", err)
			}
			// The connect lands in the backlog, so the accept below
			// returns instead of blocking the thread's connection.
			client, err := socket.Socket(rsyscall.LocalThread, structs.AF_INET, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("client socket: %v", err)
			}
			defer client.Close()
			name_sa, err := socket.Getsockname(ln)
			if err != nil {
				t.Fatalf("getsockname: %v", err)
			}
			if err := socket.Connect(client, name_sa); err != nil {
				t.Fatalf("connect: %v", err)
			}
			accepted, peer, err := socket.Accept(ln)
			if err != nil {
				t.Fatalf("accept: %v", err)
			}
			defer accepted.Close()
			clientAddr, err := socket.Getsockname(client)
			if err != nil {
				t.Fatalf("getsockname client: %v", err)
			}
			assertSockaddrInet(t, peer, 0)
			if !sockaddrEqual(peer, clientAddr) {
				t.Fatalf("accepted peer %v != client addr %v", peer, clientAddr)
			}
			serverPeer, err := socket.Getpeername(accepted)
			if err != nil {
				t.Fatalf("getpeername accepted: %v", err)
			}
			assertSockaddrInet(t, serverPeer, 0)
			// Data flows through the accepted connection.
			if _, err := socket.Sendto(client, []byte("hello"), 0, nil); err != nil {
				t.Fatalf("sendto: %v", err)
			}
			buf := make([]byte, 16)
			n, _, err := socket.Recvfrom(accepted, buf, 0)
			if err != nil || n != 5 || string(buf[:n]) != "hello" {
				t.Fatalf("recvfrom accepted: %d, %q, %v", n, buf[:n], err)
			}
		})
	}
}

// sockaddrEqual compares two parsed addresses for equality.
func sockaddrEqual(a, b structs.Sockaddr) bool {
	switch a := a.(type) {
	case *structs.SockaddrIn:
		b, ok := b.(*structs.SockaddrIn)
		return ok && *a == *b
	case *structs.SockaddrUn:
		b, ok := b.(*structs.SockaddrUn)
		return ok && a.Path == b.Path
	}
	return a == nil && b == nil
}

func TestUdpSendtoRecvfrom(t *testing.T) {
	for name, thread := range threads(t) {
		t.Run(name, func(t *testing.T) {
			rx, err := socket.Socket(thread, structs.AF_INET, structs.SocketType(syscall.SOCK_DGRAM), 0)
			if err != nil {
				t.Fatalf("rx socket: %v", err)
			}
			defer rx.Close()
			if err := socket.Bind(rx, &structs.SockaddrIn{Port: 0, IP: [4]byte{127, 0, 0, 1}}); err != nil {
				t.Fatalf("bind: %v", err)
			}
			addr, err := socket.Getsockname(rx)
			if err != nil {
				t.Fatalf("getsockname: %v", err)
			}
			tx, err := socket.Socket(rsyscall.LocalThread, structs.AF_INET, structs.SocketType(syscall.SOCK_DGRAM), 0)
			if err != nil {
				t.Fatalf("tx socket: %v", err)
			}
			defer tx.Close()
			if n, err := socket.Sendto(tx, []byte("datagram"), 0, addr); err != nil || n != 8 {
				t.Fatalf("sendto: %d, %v", n, err)
			}
			buf := make([]byte, 16)
			n, from, err := socket.Recvfrom(rx, buf, 0)
			if err != nil || n != 8 || string(buf[:n]) != "datagram" {
				t.Fatalf("recvfrom: %d, %q, %v", n, buf[:n], err)
			}
			assertSockaddrInet(t, from, 0)
		})
	}
}

func TestUnixBindGetsockname(t *testing.T) {
	for name, thread := range threads(t) {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "sock")
			fd, err := socket.Socket(thread, structs.AF_UNIX, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socket: %v", err)
			}
			defer fd.Close()
			if err := socket.Bind(fd, &structs.SockaddrUn{Path: path}); err != nil {
				t.Fatalf("bind: %v", err)
			}
			got, err := socket.Getsockname(fd)
			if err != nil {
				t.Fatalf("getsockname: %v", err)
			}
			un, ok := got.(*structs.SockaddrUn)
			if !ok {
				t.Fatalf("address is %T, want *structs.SockaddrUn", got)
			}
			if un.Path != path {
				t.Fatalf("path = %q, want %q", un.Path, path)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("socket file missing: %v", err)
			}
		})
	}
}

func TestSendmsgRecvmsgRights(t *testing.T) {
	for name, thread := range threads(t) {
		t.Run(name, func(t *testing.T) {
			conn, err := socket.Socketpair(thread, structs.AF_UNIX, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socketpair: %v", err)
			}
			defer conn.A.Close()
			defer conn.B.Close()
			// The transmitted descriptor: a TCP socket bound to an
			// ephemeral port, so the received copy is identifiable by
			// its address.
			sent, err := socket.Socket(thread, structs.AF_INET, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socket: %v", err)
			}
			defer sent.Close()
			if err := socket.Bind(sent, &structs.SockaddrIn{Port: 0, IP: [4]byte{127, 0, 0, 1}}); err != nil {
				t.Fatalf("bind: %v", err)
			}
			want, err := socket.Getsockname(sent)
			if err != nil {
				t.Fatalf("getsockname: %v", err)
			}
			if n, err := socket.Sendmsg(conn.A, []byte("fd"), []*rsyscall.FileDescriptor{sent}, 0); err != nil || n != 2 {
				t.Fatalf("sendmsg: %d, %v", n, err)
			}
			buf := make([]byte, 16)
			n, fds, err := socket.Recvmsg(conn.B, buf, 0)
			if err != nil || n != 2 || string(buf[:n]) != "fd" {
				t.Fatalf("recvmsg: %d, %q, %v", n, buf[:n], err)
			}
			if len(fds) != 1 {
				t.Fatalf("recvmsg returned %d fds, want 1", len(fds))
			}
			defer fds[0].Close()
			got, err := socket.Getsockname(fds[0])
			if err != nil {
				t.Fatalf("getsockname received fd: %v", err)
			}
			if !sockaddrEqual(got, want) {
				t.Fatalf("received fd address %v != sent fd address %v", got, want)
			}
		})
	}
}

func TestRecvmsgNoRights(t *testing.T) {
	for name, thread := range threads(t) {
		t.Run(name, func(t *testing.T) {
			conn, err := socket.Socketpair(thread, structs.AF_UNIX, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socketpair: %v", err)
			}
			defer conn.A.Close()
			defer conn.B.Close()
			if _, err := socket.Sendmsg(conn.A, []byte("plain"), nil, 0); err != nil {
				t.Fatalf("sendmsg: %v", err)
			}
			buf := make([]byte, 16)
			n, fds, err := socket.Recvmsg(conn.B, buf, 0)
			if err != nil || n != 5 || string(buf[:n]) != "plain" {
				t.Fatalf("recvmsg: %d, %q, %v", n, buf[:n], err)
			}
			if len(fds) != 0 {
				t.Fatalf("recvmsg returned %d fds, want 0", len(fds))
			}
		})
	}
}

func TestShutdown(t *testing.T) {
	for name, thread := range threads(t) {
		t.Run(name, func(t *testing.T) {
			conn, err := socket.Socketpair(thread, structs.AF_UNIX, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socketpair: %v", err)
			}
			defer conn.A.Close()
			defer conn.B.Close()
			if err := socket.Shutdown(conn.A, socket.SHUT_WR); err != nil {
				t.Fatalf("shutdown: %v", err)
			}
			// Writes on the shut-down end fail with EPIPE.
			if _, err := socket.Sendto(conn.A, []byte("x"), 0, nil); !errors.Is(err, syscall.EPIPE) {
				t.Fatalf("sendto after SHUT_WR: got %v, want EPIPE", err)
			}
			// The other end reads end-of-file.
			buf := make([]byte, 8)
			n, _, err := socket.Recvfrom(conn.B, buf, 0)
			if err != nil || n != 0 {
				t.Fatalf("recvfrom after peer SHUT_WR: %d, %v, want 0, nil", n, err)
			}
		})
	}
}

func TestSetGetsockopt(t *testing.T) {
	for name, thread := range threads(t) {
		t.Run(name, func(t *testing.T) {
			fd, err := socket.Socket(thread, structs.AF_INET, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socket: %v", err)
			}
			defer fd.Close()
			// SO_TYPE reports the socket type.
			n, err := socket.Getsockopt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE, make([]byte, 4))
			if err != nil {
				t.Fatalf("getsockopt SO_TYPE: %v", err)
			}
			if n != 4 {
				t.Fatalf("SO_TYPE length %d, want 4", n)
			}
			// SO_REUSEADDR round-trips through setsockopt.
			one := binary.LittleEndian.AppendUint32(nil, 1)
			if err := socket.Setsockopt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, one); err != nil {
				t.Fatalf("setsockopt: %v", err)
			}
			buf := make([]byte, 4)
			if _, err := socket.Getsockopt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, buf); err != nil {
				t.Fatalf("getsockopt: %v", err)
			}
			if got := binary.LittleEndian.Uint32(buf); got != 1 {
				t.Fatalf("SO_REUSEADDR = %d, want 1", got)
			}
			// SO_ACCEPTCONN flips at listen.
			var listening int32
			b4 := make([]byte, 4)
			if _, err := socket.Getsockopt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN, b4); err != nil {
				t.Fatalf("getsockopt SO_ACCEPTCONN: %v", err)
			}
			listening = int32(binary.LittleEndian.Uint32(b4))
			if listening != 0 {
				t.Fatalf("SO_ACCEPTCONN before listen = %d, want 0", listening)
			}
			if err := socket.Listen(fd, 4); err != nil {
				t.Fatalf("listen: %v", err)
			}
			if _, err := socket.Getsockopt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN, b4); err != nil {
				t.Fatalf("getsockopt SO_ACCEPTCONN: %v", err)
			}
			listening = int32(binary.LittleEndian.Uint32(b4))
			if listening != 1 {
				t.Fatalf("SO_ACCEPTCONN after listen = %d, want 1", listening)
			}
		})
	}
}

func TestGetsockoptBadLevel(t *testing.T) {
	for name, thread := range threads(t) {
		t.Run(name, func(t *testing.T) {
			fd, err := socket.Socket(thread, structs.AF_INET, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socket: %v", err)
			}
			defer fd.Close()
			if _, err := socket.Getsockopt(fd, 9999, 9999, make([]byte, 4)); !errors.Is(err, syscall.ENOTSUP) {
				t.Fatalf("getsockopt with bad level: got %v, want ENOTSUP", err)
			}
		})
	}
}

func TestUseAfterClose(t *testing.T) {
	for name, thread := range threads(t) {
		t.Run(name, func(t *testing.T) {
			fd, err := socket.Socket(thread, structs.AF_INET, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socket: %v", err)
			}
			if err := fd.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			if err := socket.Bind(fd, &structs.SockaddrIn{Port: 1, IP: [4]byte{127, 0, 0, 1}}); !errors.Is(err, rsyscall.ErrClosedHandle) {
				t.Fatalf("Bind after close: got %v, want ErrClosedHandle", err)
			}
			if _, err := socket.Getsockname(fd); !errors.Is(err, rsyscall.ErrClosedHandle) {
				t.Fatalf("Getsockname after close: got %v, want ErrClosedHandle", err)
			}
			if err := socket.Listen(fd, 1); !errors.Is(err, rsyscall.ErrClosedHandle) {
				t.Fatalf("Listen after close: got %v, want ErrClosedHandle", err)
			}
			if _, _, err := socket.Accept(fd); !errors.Is(err, rsyscall.ErrClosedHandle) {
				t.Fatalf("Accept after close: got %v, want ErrClosedHandle", err)
			}
		})
	}
}

func TestAcceptNotListening(t *testing.T) {
	for name, thread := range threads(t) {
		t.Run(name, func(t *testing.T) {
			fd, err := socket.Socket(thread, structs.AF_INET, structs.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("socket: %v", err)
			}
			defer fd.Close()
			if _, _, err := socket.Accept(fd); !errors.Is(err, syscall.EINVAL) {
				t.Fatalf("accept on unlisted socket: got %v, want EINVAL", err)
			}
		})
	}
}
