package wish

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"testing"
	"time"

	"integration/rsyscall"
	"integration/rsyscall/epoll"
)

func TestMain(m *testing.M) {
	// Test binaries double as servers in other packages' tests when re-exec'd
	// with a serve flag; without this the re-executed binary would rerun the
	// whole suite and fork-bomb.
	rsyscall.ServeIfServer()
	os.Exit(m.Run())
}

// testGranter resolves every wish with a fixed value.
type testGranter struct{ value any }

func (g testGranter) Grant(w *Wish) error { return w.Resolve(g.value) }

func TestWishFor(t *testing.T) {
	ctx := WithGranter(context.Background(), testGranter{value: "pie"})
	got, err := WishFor[string](ctx, "flavor?")
	if err != nil {
		t.Fatal(err)
	}
	if got != "pie" {
		t.Fatalf("WishFor = %q", got)
	}
}

func TestWishWithoutGranter(t *testing.T) {
	if _, err := WishFor[int](context.Background(), "number?"); err == nil {
		t.Fatal("wish without a granter = nil error")
	}
}

// asyncGranter resolves after a delay, so WishFor can be seen blocking.
type asyncGranter struct{}

func (asyncGranter) Grant(w *Wish) error {
	go func() {
		time.Sleep(20 * time.Millisecond)
		w.Resolve(int64(42))
	}()
	return nil
}

func TestWishBlocksForResolution(t *testing.T) {
	ctx := WithGranter(context.Background(), asyncGranter{})
	got, err := WishFor[int64](ctx, "number?")
	if err != nil {
		t.Fatal(err)
	}
	if got != 42 {
		t.Fatalf("WishFor = %d", got)
	}
}

// TestRunREPL serves a REPL over a socketpair: lines come in, the eval
// echoes them, and a convertible line ends it. Hangup ends it too.
func TestRunREPL(t *testing.T) {
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer inR.Close()
	defer inW.Close()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer outR.Close()
	defer outW.Close()

	efd, err := epoll.NewEpoller(rsyscall.LocalThread)
	if err != nil {
		t.Fatal(err)
	}
	defer efd.Stop()
	inAfd, err := efd.MakeNewAfd(rsyscall.LocalThread.InheritFD(int(inR.Fd())),
		epoll.EventIn|epoll.EventOut|epoll.EventRdhup)
	if err != nil {
		t.Fatal(err)
	}
	defer inAfd.Close()
	outAfd, err := efd.MakeNewAfd(rsyscall.LocalThread.InheritFD(int(outW.Fd())),
		epoll.EventIn|epoll.EventOut)
	if err != nil {
		t.Fatal(err)
	}
	defer outAfd.Close()

	go func() {
		io.WriteString(inW, "echo me\n")
	}()

	done := make(chan error, 1)
	go func() {
		v, err := RunREPL(context.Background(), inAfd, outAfd,
			reflectString, "say something", nil,
			func(line string, _ map[string]any) (string, error) { return line, nil })
		if err != nil {
			done <- err
			return
		}
		if v != "echo me" {
			done <- errors.New("REPL resolved with " + v.(string))
			return
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunREPL did not finish")
	}
}

// reflectString is the wished type for the REPL test.
var reflectString = reflect.TypeOf("")

// TestConsoleServerGenie grants a wish over the genie's unix socket.
func TestConsoleServerGenie(t *testing.T) {
	dir := t.TempDir()
	g, err := NewConsoleServerGenie(rsyscall.LocalThread, rsyscall.Path(dir), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Stop()

	granted := make(chan error, 1)
	var got string
	go func() {
		ctx := WithGranter(context.Background(), g)
		v, err := WishFor[string](ctx, "give me a word")
		got = v
		granted <- err
	}()

	// Connect like socat would and answer the REPL's message.
	sock, err := net.Dial("unix", g.SockPath())
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	buf := make([]byte, 256)
	if _, err := io.ReadAtLeast(sock, buf, 1); err != nil {
		t.Fatalf("reading the wish message: %v", err)
	}
	if _, err := sock.Write([]byte("granted\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-granted:
		if err != nil {
			t.Fatal(err)
		}
		if got != "granted" {
			t.Fatalf("wish resolved with %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("wish was never granted")
	}
}

// TestConsoleServerGenieHangup checks that a client that hangs up without
// granting fails the wish instead of hanging.
func TestConsoleServerGenieHangup(t *testing.T) {
	dir := t.TempDir()
	g, err := NewConsoleServerGenie(rsyscall.LocalThread, rsyscall.Path(dir), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Stop()
	granted := make(chan error, 1)
	go func() {
		ctx := WithGranter(context.Background(), g)
		_, err := WishFor[string](ctx, "give me a word")
		granted <- err
	}()
	sock, err := net.Dial("unix", g.SockPath())
	if err != nil {
		t.Fatal(err)
	}
	sock.Close() // hang up without granting
	select {
	case err := <-granted:
		if err == nil {
			t.Fatal("hangup granted the wish")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("hangup did not end the REPL")
	}
}
