package wish

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"syscall"

	"integration/rsyscall"
	"integration/rsyscall/environ"
	"integration/rsyscall/epoll"
	"integration/rsyscall/socket"
	"integration/rsyscall/structs"
	"integration/rsyscall/unistd"
)

// ConsoleGenie grants wishes over the thread's console: two `cat`
// processes shuttle bytes between the terminal and the REPL, the original's
// ConsoleGenie trick. One cat reads the thread's terminal stdin and writes
// into a pipe; the other reads a pipe and writes to the thread's terminal
// stdout.
type ConsoleGenie struct {
	thread *rsyscall.Thread
	cat    rsyscall.Path
	eval   EvalFunc

	efd *epoll.Epoller
	mu  sync.Mutex
}

// NewConsoleGenie returns a genie granting wishes through the thread's
// terminal: cat is located on the thread, and eval evaluates REPL lines.
func NewConsoleGenie(t *rsyscall.Thread, eval EvalFunc) (*ConsoleGenie, error) {
	cat, err := environ.Which(t, "cat")
	if err != nil {
		return nil, fmt.Errorf("wish: finding cat: %w", err)
	}
	// The epoller runs in this process: the pipe ends it watches are
	// parent-side copies of the thread's pipe ends.
	efd, err := epoll.NewEpoller(rsyscall.LocalThread)
	if err != nil {
		return nil, fmt.Errorf("wish: epoller: %w", err)
	}
	return &ConsoleGenie{thread: t, cat: cat, eval: eval, efd: efd}, nil
}

// Close stops the genie's epoller.
func (g *ConsoleGenie) Close() { g.efd.Stop() }

// Grant presents the wish on the console REPL and blocks for its
// resolution, typed as wanted.
func (g *ConsoleGenie) Grant(w *Wish) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	toTerm, err := unistd.Pipe2(g.thread, 0)
	if err != nil {
		return fmt.Errorf("wish: to-term pipe: %w", err)
	}
	defer toTerm.Write.Close()
	fromTerm, err := unistd.Pipe2(g.thread, 0)
	if err != nil {
		return fmt.Errorf("wish: from-term pipe: %w", err)
	}
	defer fromTerm.Read.Close()

	// The stdin cat reads the thread's terminal stdin (its inherited fd
	// 0) and writes into the from-term pipe; the stdout cat reads the
	// to-term pipe and writes to the thread's terminal stdout (fd 1).
	// The shell form moves each pipe end onto cat's fd 3.
	catOut := (rsyscall.Command{
		Path: g.cat,
		Args: []string{">&3"},
		Fds:  []*rsyscall.FileDescriptor{fromTerm.Write.Handle()},
	}).InShellForm()
	outProc, err := g.thread.Clone()
	if err != nil {
		return fmt.Errorf("wish: cloning for stdin cat: %w", err)
	}
	procOut, err := outProc.Exec(catOut)
	if err != nil {
		fromTerm.Write.Close()
		return fmt.Errorf("wish: exec stdin cat: %w", err)
	}
	// The cat received its copy of the pipe end at exec; drop the
	// parent's copy so the read end sees EOF/RDHUP once the cat exits
	// (the original hands the end over with take_fd).
	fromTerm.Write.Close()
	go func() {
		_ = procOut.Check()
		if !outProc.IsLocal() {
			_ = outProc.Exit()
		}
	}()
	// cat reads our pipe and writes to the thread's stdout (terminal).
	catIn := (rsyscall.Command{
		Path: g.cat,
		Args: []string{"<&3"},
		Fds:  []*rsyscall.FileDescriptor{toTerm.Read.Handle()},
	}).InShellForm()
	inProc, err := g.thread.Clone()
	if err != nil {
		return fmt.Errorf("wish: cloning for stdout cat: %w", err)
	}
	procIn, err := inProc.Exec(catIn)
	if err != nil {
		toTerm.Read.Close()
		return fmt.Errorf("wish: exec stdout cat: %w", err)
	}
	// Same handover for the read end the stdout cat consumes.
	toTerm.Read.Close()
	go func() {
		_ = procIn.Check()
		if !inProc.IsLocal() {
			_ = inProc.Exit()
		}
	}()

	inAfd, inDup, err := g.asyncFD(fromTerm.Read)
	if err != nil {
		return err
	}
	defer inAfd.Close()
	if inDup != nil {
		defer inDup.Close()
	}
	outAfd, outDup, err := g.asyncFD(toTerm.Write)
	if err != nil {
		return err
	}
	defer outAfd.Close()
	if outDup != nil {
		defer outDup.Close()
	}

	vars := map[string]any{"wish": w}
	v, err := RunREPL(context.Background(), inAfd, outAfd, w.WantedType, w.Message, vars, g.eval)
	if err != nil {
		return err
	}
	if reflect.TypeOf(v) != w.WantedType {
		w.Reject(fmt.Errorf("wish: granted %T, wanted %s", v, w.WantedType))
		return nil
	}
	return w.Resolve(v)
}

// asyncFD wraps a thread-side pipe end for async use in this process:
// remote pipe ends are dup'd, giving a parent-side copy of the same open
// file description (closed by the caller when the AsyncFD is done).
func (g *ConsoleGenie) asyncFD(ufd *unistd.FD) (*epoll.AsyncFD, *rsyscall.FileDescriptor, error) {
	handle := ufd.Handle()
	var dup *rsyscall.FileDescriptor
	if !handle.IsLocal() {
		d, err := handle.Dup()
		if err != nil {
			return nil, nil, fmt.Errorf("wish: copying pipe end to parent: %w", err)
		}
		dup = d
		handle = d
	}
	afd, err := g.efd.MakeNewAfd(handle,
		epoll.EventIn|epoll.EventOut|epoll.EventRdhup|epoll.EventHup)
	if err != nil {
		return nil, nil, err
	}
	return afd, dup, nil
}

// ConsoleServerGenie grants wishes over unix sockets in a directory: one
// REPL per connection, the original's ConsoleServerGenie. Connect with
// socat, or anything speaking the line protocol; the next connection
// receives the next wish.
type ConsoleServerGenie struct {
	sockPath string
	listen   *rsyscall.FileDescriptor
	epoller  *epoll.Epoller
	eval     EvalFunc

	conns chan *rsyscall.FileDescriptor

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

// NewConsoleServerGenie listens on a uniquely named unix socket in
// sockdir, one REPL per connection. The socket lives in the thread's
// context: with a remote thread, socat connects from elsewhere.
func NewConsoleServerGenie(t *rsyscall.Thread, sockdir rsyscall.Path, eval EvalFunc) (*ConsoleServerGenie, error) {
	name := uniqueName()
	sockPath := filepath.Join(string(sockdir), name)
	fd, err := socket.Socket(t, structs.AF_UNIX,
		structs.SocketType(structs.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC), 0)
	if err != nil {
		return nil, fmt.Errorf("wish: socket: %w", err)
	}
	if err := socket.Bind(fd, &structs.SockaddrUn{Path: sockPath}); err != nil {
		fd.Close()
		return nil, fmt.Errorf("wish: bind %s: %w", sockPath, err)
	}
	if err := socket.Listen(fd, 8); err != nil {
		fd.Close()
		return nil, fmt.Errorf("wish: listen %s: %w", sockPath, err)
	}
	epoller, err := epoll.NewEpoller(rsyscall.LocalThread)
	if err != nil {
		fd.Close()
		return nil, fmt.Errorf("wish: epoller: %w", err)
	}
	listen := fd
	if !fd.IsLocal() {
		d, err := fd.Dup()
		if err != nil {
			epoller.Stop()
			fd.Close()
			return nil, fmt.Errorf("wish: copying listen socket to parent: %w", err)
		}
		listen = d
	}
	g := &ConsoleServerGenie{
		sockPath: sockPath,
		listen:   listen,
		epoller:  epoller,
		eval:     eval,
		conns:    make(chan *rsyscall.FileDescriptor, 4),
	}
	g.wg.Add(1)
	go g.serve()
	return g, nil
}

// SockPath returns the path of the genie's listening socket.
func (g *ConsoleServerGenie) SockPath() string { return g.sockPath }

// uniqueName gives each socket a unique name, the original's
// _uniquify_name.
var (
	genieMu    sync.Mutex
	genieCount int
)

func uniqueName() string {
	genieMu.Lock()
	defer genieMu.Unlock()
	genieCount++
	return fmt.Sprintf("genie-%d.sock", genieCount)
}

// serve accepts connections and hands them to whoever grants next.
func (g *ConsoleServerGenie) serve() {
	defer g.wg.Done()
	afd, err := g.epoller.MakeNewAfd(g.listen, epoll.EventIn)
	if err != nil {
		return
	}
	defer afd.Close()
	for {
		g.mu.Lock()
		closed := g.closed
		g.mu.Unlock()
		if closed {
			return
		}
		conn, _, err := afd.Accept()
		if err != nil {
			return
		}
		select {
		case g.conns <- conn:
		default:
			// Nobody is granting; drop the excess connection.
			conn.Close()
		}
	}
}

// Grant serves the wish over the next connection to the genie's socket.
func (g *ConsoleServerGenie) Grant(w *Wish) error {
	g.mu.Lock()
	closed := g.closed
	g.mu.Unlock()
	if closed {
		return fmt.Errorf("wish: genie is stopped")
	}
	conn, ok := <-g.conns
	if !ok {
		return fmt.Errorf("wish: genie is stopped")
	}
	defer conn.Close()
	afd, err := g.epoller.MakeNewAfd(conn,
		epoll.EventIn|epoll.EventOut|epoll.EventRdhup|epoll.EventHup)
	if err != nil {
		return err
	}
	defer afd.Close()
	vars := map[string]any{"wish": w}
	v, err := RunREPL(context.Background(), afd, afd, w.WantedType, w.Message, vars, g.eval)
	if err != nil {
		return err
	}
	if reflect.TypeOf(v) != w.WantedType {
		w.Reject(fmt.Errorf("wish: granted %T, wanted %s", v, w.WantedType))
		return nil
	}
	return w.Resolve(v)
}

// Stop closes the listening socket and ends all REPLs.
func (g *ConsoleServerGenie) Stop() {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.closed = true
	close(g.conns)
	g.mu.Unlock()
	g.epoller.Stop()
	g.listen.Close()
	g.wg.Wait()
}
