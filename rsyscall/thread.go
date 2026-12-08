package rsyscall

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// Command is a program to exec, with its argument vector (not including the
// program path) and file descriptors to pass to it: the exec'd program
// receives Fds as file descriptors 3, 4, 5, ... in order.
type Command struct {
	Path Path
	Args []string
	Fds  []*FileDescriptor
}

// ChildProcess is a monitorable child process.
type ChildProcess struct {
	proc *os.Process
}

// Check waits for the child process to exit and returns an error if it exits
// uncleanly.
func (c *ChildProcess) Check() error {
	state, err := c.proc.Wait()
	if err != nil {
		return fmt.Errorf("waiting for child process: %w", err)
	}
	if code := state.ExitCode(); code != 0 {
		return fmt.Errorf("child process exited uncleanly: %v", state)
	}
	return nil
}

type backend interface {
	Mkdir(Path) error
	Chdir(Path) error
	Mkdtemp() (Path, error)
	Socket(AddressFamily, SocketType) (*FileDescriptor, error)
	Exec(Command) (*ChildProcess, error)
}

// Thread is a thread under our control: syscalls issued on it run in its
// context.
type Thread struct {
	b   backend
	cwd Path
}

// Clone starts a new thread as a child process of this one. The child
// inherits the working directory but not the fd table: fds created in a
// cloned thread are transported to this process when created.
func (t *Thread) Clone() (*Thread, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locating executable for new thread: %w", err)
	}
	socks, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, fmt.Errorf("creating command socket: %w", err)
	}
	parent := os.NewFile(uintptr(socks[0]), "rsyscall-command")
	child := os.NewFile(uintptr(socks[1]), "rsyscall-command-child")
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), serverEnvVar+"=1")
	cmd.ExtraFiles = []*os.File{child}
	cmd.Dir = string(t.cwd)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := setCloexec(socks[0]); err != nil {
		parent.Close()
		child.Close()
		return nil, fmt.Errorf("setting up command socket: %w", err)
	}
	// without CLOEXEC on this end, the raw fd leaks into the child alongside
	// the dup that ExtraFiles installs at fd 3, and the leaked copy keeps the
	// command socket open across every exec done on the thread
	if err := setCloexec(socks[1]); err != nil {
		parent.Close()
		child.Close()
		return nil, fmt.Errorf("setting up command socket: %w", err)
	}
	if err := cmd.Start(); err != nil {
		parent.Close()
		child.Close()
		return nil, fmt.Errorf("starting syscall server: %w", err)
	}
	child.Close()
	return &Thread{b: &childBackend{conn: parent, proc: cmd.Process}, cwd: t.cwd}, nil
}

// Mkdir creates a directory in the thread's context.
func (t *Thread) Mkdir(p Path) error {
	return t.b.Mkdir(p)
}

// Chdir changes the thread's working directory; it is inherited over exec.
func (t *Thread) Chdir(p Path) error {
	if err := t.b.Chdir(p); err != nil {
		return err
	}
	t.cwd = t.resolve(p)
	return nil
}

// Mkdtemp creates a temporary directory and returns its path.
func (t *Thread) Mkdtemp() (Path, error) {
	return t.b.Mkdtemp()
}

// Socket creates a socket in the thread's context.
func (t *Thread) Socket(domain AddressFamily, typ SocketType) (*FileDescriptor, error) {
	return t.b.Socket(domain, typ)
}

// Exec execs the command in the thread's context, replacing the thread; the
// returned process can be monitored. Execing from LocalThread replaces this
// process, so on success that call never returns. If the exec itself fails,
// the thread stays usable and the error is returned.
func (t *Thread) Exec(cmd Command) (*ChildProcess, error) {
	return t.b.Exec(cmd)
}

// resolve turns p into an absolute path relative to the thread's cwd.
func (t *Thread) resolve(p Path) Path {
	if filepath.IsAbs(string(p)) {
		return p
	}
	return t.cwd.Join(string(p))
}

func requestBuf(op byte, payload []byte) []byte {
	buf := make([]byte, 3, 3+len(payload))
	buf[0] = op
	binary.LittleEndian.PutUint16(buf[1:3], uint16(len(payload)))
	return append(buf, payload...)
}

func readErrno(conn *os.File) (int32, error) {
	var buf [4]byte
	if _, err := io.ReadFull(conn, buf[:]); err != nil {
		return 0, err
	}
	return int32(binary.LittleEndian.Uint32(buf[:])), nil
}

func errnoError(errno int32) error {
	if errno == 0 {
		return nil
	}
	return syscall.Errno(errno)
}
