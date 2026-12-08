package rsyscall

import (
	"encoding/binary"
	"io"
	"os"
	"strings"
	"syscall"
)

// Cloned threads are backed by this process itself, re-exec'd with
// serverEnvVar set: it serves its parent's syscalls over the command socket
// until the parent closes the socket or execs a program in it.

const (
	serverEnvVar    = "RSYSCALL_SERVER"
	serverCommandFD = 3 // the command socket, passed as an extra file
)

const (
	opMkdir byte = iota + 1
	opChdir
	opMkdtemp
	opSocket
	opExec
)

func init() {
	if os.Getenv(serverEnvVar) != "1" {
		return
	}
	os.Exit(runServer())
}

// handleOp performs one request against this process. It returns the
// connection to keep serving requests on, since exec moves it: the fds
// installed for the exec'd program need the low fd numbers that the command
// socket currently occupies.
func handleOp(
	op byte,
	payload []byte,
	fds []int,
	conn *os.File,
) (*os.File, error) {
	switch op {
	case opMkdir:
		return conn, replyErrno(conn, errnum(syscall.Mkdir(string(payload), 0o777)))
	case opChdir:
		return conn, replyErrno(conn, errnum(syscall.Chdir(string(payload))))
	case opMkdtemp:
		dir, err := os.MkdirTemp("", "")
		if rerr := replyErrno(conn, errnum(err)); rerr != nil {
			return conn, rerr
		}
		if err != nil {
			return conn, nil
		}
		return conn, replyPath(conn, dir)
	case opSocket:
		domain := binary.LittleEndian.Uint32(payload[0:4])
		typ := binary.LittleEndian.Uint32(payload[4:8])
		fd, err := syscall.Socket(int(domain), int(typ), 0)
		if err != nil {
			return conn, replyErrno(conn, errnum(err))
		}
		var buf [4]byte // errno 0: success
		if err := syscall.Sendmsg(int(conn.Fd()), buf[:], syscall.UnixRights(fd), nil, 0); err != nil {
			_ = syscall.Close(fd)
			return conn, err
		}
		syscall.Close(fd) // the parent owns the received duplicate now
		return conn, nil
	case opExec:
		return execCmd(payload, fds, conn)
	}
	return conn, nil
}

// execCmd execs the program, installing fds as file descriptors 3, 4, ...
// for it, so that they are inherited across the exec.
func execCmd(payload []byte, fds []int, conn *os.File) (*os.File, error) {
	argv := strings.Split(string(payload), "\x00")
	if len(fds) > 0 {
		// move the command socket out of the low fd numbers first, keeping
		// it usable for an error reply if the exec fails
		dupfd, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(serverCommandFD), syscall.F_DUPFD_CLOEXEC, 10)
		if errno != 0 {
			return conn, errno
		}
		conn.Close()
		conn = os.NewFile(dupfd, "rsyscall-command")
		for i := range fds {
			target := 3 + i
			// refuse to clobber an fd we don't own, like one the Go runtime
			// created; the parent gets EBUSY back
			if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(target), syscall.F_GETFD, 0); errno == 0 {
				return conn, replyErrno(conn, errnum(syscall.EBUSY))
			}
			// dup3 clears CLOEXEC on the new descriptor, so the exec'd
			// program inherits it
			if err := syscall.Dup3(fds[i], target, 0); err != nil {
				return conn, replyErrno(conn, errnum(err))
			}
			syscall.Close(fds[i])
		}
	}
	// On success this never returns: the kernel closes the command
	// socket and the parent sees EOF. On failure the thread stays
	// usable and the error goes back to the parent.
	if err := syscall.Exec(argv[0], argv, envWithout(serverEnvVar)); err != nil {
		return conn, replyErrno(conn, errnum(err))
	}
	return conn, nil
}

func runServer() int {
	conn := os.NewFile(serverCommandFD, "rsyscall-command")
	if conn == nil {
		return 1
	}
	defer conn.Close()
	// The command socket must not leak into an exec'd program; the kernel
	// closing it during exec is how the parent learns that exec succeeded.
	if err := setCloexec(serverCommandFD); err != nil {
		return 1
	}
	for {
		op, payload, fds, err := readRequest(conn)
		if err != nil {
			return 0 // the parent closed the connection
		}
		newConn, err := handleOp(op, payload, fds, conn)
		if err != nil {
			return 1
		}
		conn = newConn
	}
}

// readRequest reads one request, along with any file descriptors sent with
// it: rights are delivered with the first bytes of the request, so they are
// captured by the first recvmsg regardless of how the request is split.
func readRequest(conn *os.File) (byte, []byte, []int, error) {
	oob := make([]byte, 256)
	head := make([]byte, 3)
	n, oobn, _, _, err := syscall.Recvmsg(int(conn.Fd()), head, oob, 0)
	if err != nil {
		return 0, nil, nil, err
	}
	if n < len(head) {
		if _, err := io.ReadFull(conn, head[n:]); err != nil {
			return 0, nil, nil, err
		}
	}
	fds, err := parseRights(oob[:oobn])
	if err != nil {
		return 0, nil, nil, err
	}
	payload := make([]byte, binary.LittleEndian.Uint16(head[1:3]))
	if _, err := io.ReadFull(conn, payload); err != nil {
		return 0, nil, nil, err
	}
	return head[0], payload, fds, nil
}

func parseRights(oob []byte) ([]int, error) {
	if len(oob) == 0 {
		return nil, nil
	}
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, err
	}
	var fds []int
	for _, msg := range msgs {
		rights, err := syscall.ParseUnixRights(&msg)
		if err != nil {
			return nil, err
		}
		fds = append(fds, rights...)
	}
	return fds, nil
}

func replyErrno(conn *os.File, errno int32) error {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], uint32(errno))
	_, err := conn.Write(buf[:])
	return err
}

func replyPath(conn *os.File, path string) error {
	buf := make([]byte, 2, 2+len(path))
	binary.LittleEndian.PutUint16(buf[:2], uint16(len(path)))
	buf = append(buf, path...)
	_, err := conn.Write(buf)
	return err
}

func errnum(err error) int32 {
	if err == nil {
		return 0
	}
	if errno, ok := err.(syscall.Errno); ok {
		return int32(errno)
	}
	return 255
}

func envWithout(name string) []string {
	prefix := name + "="
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, prefix) {
			env = append(env, kv)
		}
	}
	return env
}

func setCloexec(fd int) error {
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, syscall.FD_CLOEXEC)
	if errno != 0 {
		return errno
	}
	return nil
}
