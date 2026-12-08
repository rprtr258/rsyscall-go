package rsyscall

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

func writeRequest(conn *os.File, op byte, payload []byte) error {
	_, err := conn.Write(requestBuf(op, payload))
	return err
}

// LocalThread is the thread running this process.
var LocalThread = func() *Thread {
	wd, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	return &Thread{b: localBackend{}, cwd: Path(wd)}
}()

// localBackend performs syscalls in this process.
type localBackend struct{}

func (localBackend) Mkdir(p Path) error {
	return syscall.Mkdir(string(p), 0o777)
}

func (localBackend) Chdir(p Path) error {
	return syscall.Chdir(string(p))
}

func (localBackend) Mkdtemp() (Path, error) {
	dir, err := os.MkdirTemp("", "")
	return Path(dir), err
}

func (localBackend) Socket(domain AddressFamily, typ SocketType) (*FileDescriptor, error) {
	fd, err := syscall.Socket(int(domain), int(typ), 0)
	if err != nil {
		return nil, err
	}
	return &FileDescriptor{fd: fd}, nil
}

func (localBackend) Exec(cmd Command) (*ChildProcess, error) {
	for _, fd := range cmd.Fds {
		// fds are inherited at their existing numbers, so CLOEXEC must be
		// cleared for the exec'd program to receive them
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd.fd), syscall.F_SETFD, 0); errno != 0 {
			return nil, errno
		}
	}
	argv := append([]string{string(cmd.Path)}, cmd.Args...)
	return nil, syscall.Exec(string(cmd.Path), argv, os.Environ())
}

// childBackend talks to a forked syscall-server child process.
type childBackend struct {
	conn *os.File
	proc *os.Process
}

func (b *childBackend) Mkdir(p Path) error {
	errno, err := b.call(opMkdir, []byte(p))
	if err != nil {
		return err
	}
	return errnoError(errno)
}

func (b *childBackend) Chdir(p Path) error {
	errno, err := b.call(opChdir, []byte(p))
	if err != nil {
		return err
	}
	return errnoError(errno)
}

func (b *childBackend) Mkdtemp() (Path, error) {
	if err := b.assertAlive(); err != nil {
		return "", err
	}
	if err := writeRequest(b.conn, opMkdtemp, nil); err != nil {
		return "", err
	}
	errno, err := readErrno(b.conn)
	if err != nil {
		return "", err
	}
	if errno != 0 {
		return "", errnoError(errno)
	}
	var hdr [2]byte
	if _, err := io.ReadFull(b.conn, hdr[:]); err != nil {
		return "", err
	}
	buf := make([]byte, binary.LittleEndian.Uint16(hdr[:]))
	if _, err := io.ReadFull(b.conn, buf); err != nil {
		return "", err
	}
	return Path(buf), nil
}

func (b *childBackend) Socket(domain AddressFamily, typ SocketType) (*FileDescriptor, error) {
	if err := b.assertAlive(); err != nil {
		return nil, err
	}
	payload := make([]byte, 8)
	binary.LittleEndian.PutUint32(payload[0:4], uint32(domain))
	binary.LittleEndian.PutUint32(payload[4:8], uint32(typ))
	if err := writeRequest(b.conn, opSocket, payload); err != nil {
		return nil, err
	}
	var buf [4]byte
	oob := make([]byte, 64) // room for one SCM_RIGHTS message
	n, oobn, _, _, err := syscall.Recvmsg(int(b.conn.Fd()), buf[:], oob, 0)
	if err != nil {
		return nil, err
	}
	if n != len(buf) {
		return nil, errors.New("short reply from thread")
	}
	if errno := int32(binary.LittleEndian.Uint32(buf[:])); errno != 0 {
		return nil, errnoError(errno)
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, err
	}
	if len(msgs) != 1 {
		return nil, errors.New("no file descriptor received from thread")
	}
	fds, err := syscall.ParseUnixRights(&msgs[0])
	if err != nil {
		return nil, err
	}
	return &FileDescriptor{fd: fds[0]}, nil
}

func (b *childBackend) Exec(cmd Command) (*ChildProcess, error) {
	if err := b.assertAlive(); err != nil {
		return nil, err
	}
	argv := append([]string{string(cmd.Path)}, cmd.Args...)
	payload := []byte(strings.Join(argv, "\x00"))
	fds := make([]int, len(cmd.Fds))
	for i, fd := range cmd.Fds {
		fds[i] = fd.fd
	}
	if len(fds) == 0 {
		if err := writeRequest(b.conn, opExec, payload); err != nil {
			return nil, err
		}
	} else {
		// the fds travel to the thread over SCM_RIGHTS; the server dups
		// them to 3, 4, ... before exec
		if err := syscall.Sendmsg(int(b.conn.Fd()), requestBuf(opExec, payload), syscall.UnixRights(fds...), nil, 0); err != nil {
			return nil, err
		}
	}
	var buf [4]byte
	_, err := io.ReadFull(b.conn, buf[:])
	b.conn.Close()
	b.conn = nil
	if err == nil {
		return nil, fmt.Errorf("exec %s: %w", cmd.Path,
			errnoError(int32(binary.LittleEndian.Uint32(buf[:]))))
	}
	if err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	// EOF: the kernel closed the command socket during exec, so the program
	// is running.
	return &ChildProcess{proc: b.proc}, nil
}

func (b *childBackend) call(op byte, payload []byte) (int32, error) {
	if err := b.assertAlive(); err != nil {
		return 0, err
	}
	if err := writeRequest(b.conn, op, payload); err != nil {
		return 0, err
	}
	errno, err := readErrno(b.conn)
	return int32(errno), err
}

func (b *childBackend) assertAlive() error {
	if b.conn == nil {
		return errors.New("thread is no longer usable: it exec'd a program")
	}
	return nil
}
