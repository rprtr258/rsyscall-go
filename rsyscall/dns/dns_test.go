package dns

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"testing"

	"integration/rsyscall"
	"integration/rsyscall/structs"
)

func TestMain(m *testing.M) {
	// Test binaries double as servers in other packages' tests when re-exec'd
	// with a serve flag; without this the re-executed binary would rerun the
	// whole suite and fork-bomb.
	rsyscall.ServeIfServer()
	os.Exit(m.Run())
}

// testContext returns a fresh context for dial tests.
func testContext() context.Context { return context.Background() }

func TestLUARecord(t *testing.T) {
	l, err := ParseLUA(`A "return 1"`)
	if err != nil {
		t.Fatal(err)
	}
	if l.Type != "A" || l.Lua != "return 1" {
		t.Fatalf("parsed %+v", l)
	}
	if l.String() != `A "return 1"` {
		t.Fatalf("String = %q", l.String())
	}
	if _, err := ParseLUA(`onlyatype`); err == nil {
		t.Fatal("parse of a bare type = nil error")
	}
}

func TestSockaddrFor(t *testing.T) {
	sa, err := sockaddrFor("127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	if sa.Family() != structs.AF_INET {
		t.Fatalf("family = %v", sa.Family())
	}
	if _, err := sockaddrFor("[::1]:53"); err == nil {
		t.Fatal("IPv6 accepted; only IPv4 is supported")
	}
}

// TestDialThreadTCP dials a local TCP listener through a socket made in the
// local thread's context: the connection must carry bytes end to end.
func TestDialThreadTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type result struct {
		got []byte
		err error
	}
	served := make(chan result, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			served <- result{err: err}
			return
		}
		defer conn.Close()
		got, err := io.ReadAll(bufio.NewReader(conn))
		served <- result{got: got, err: err}
	}()

	conn, err := DialThread(testContext(), rsyscall.LocalThread, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("DialThread: %v", err)
	}
	if _, err := conn.Write([]byte("hello over a thread socket")); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.Close()
	r := <-served
	if r.err != nil {
		t.Fatalf("serve: %v", r.err)
	}
	if string(r.got) != "hello over a thread socket" {
		t.Fatalf("served %q", r.got)
	}
}

// TestDialThreadBadInput checks the error paths.
func TestDialThreadBadInput(t *testing.T) {
	if _, err := DialThread(testContext(), rsyscall.LocalThread, "ip", "1.2.3.4:53"); err == nil {
		t.Fatal("dial on an unsupported network = nil error")
	}
	if _, err := DialThread(testContext(), rsyscall.LocalThread, "tcp", "not an address"); err == nil {
		t.Fatal("dial with a bad address = nil error")
	}
}
