package user

import (
	"encoding/binary"
	"errors"
	"os"
	"strconv"
	"syscall"

	"integration/rsyscall"
)

const (
	// serverCommandFD is the fd carrying the command socket. It is the
	// core's constant: the server serves it from runServer, and nothing has
	// moved it unless an exec already happened, after which the thread is no
	// longer in unshare-user's domain.
	serverCommandFD = 3
)

// handleUnshareUser runs in the thread's server. It clone(SIGCHLD)s a
// single-threaded child — a Go process's runtime threads share CLONE_FS,
// and unshare(CLONE_NEWUSER) refuses exactly that with EINVAL — waits for
// the child's unshare, writes the child's setgroups/uid_map/gid_map (the
// procfs instance is mounted in this, the parent namespace, so the child
// could not open them for writing), then lets the child exec this server
// binary and hands the main connection over: the reply is written by hand
// over a private copy of the command socket, the socket itself is closed,
// serveConn's own sendReply therefore fails and it stops serving, and
// runServer exits the process. The re-exec'd child is the thread's server
// from here. On failure the thread keeps running and the errno comes back
// through the normal reply path.
func handleUnshareUser(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs) // this op takes no fds
	uid, gid := syscall.Getuid(), syscall.Getgid()
	// Everything the child touches is built here, before the fork: the
	// forked child is single-threaded with no runtime services, so it must
	// only make raw syscalls on pre-built buffers — execve included, hence
	// the pre-built NUL-terminated argv/env pointer arrays.
	exe, err := os.Executable()
	if err != nil {
		return []byte("rsyscall/tasks/user: resolving the server binary: " + err.Error()), nil, 255
	}
	uidMap := []byte("0 " + strconv.Itoa(uid) + " 1\n")
	gidMap := []byte("0 " + strconv.Itoa(gid) + " 1\n")
	deny := []byte("deny")
	exec := newExecBuffers(exe, os.Environ()) // RSYSCALL_SERVER=1 is inherited, so the child serves

	// pipeA: child → server, "the unshare happened". pipeB: server →
	// child, "the maps are written, exec".
	var pipeA, pipeB [2]int
	if err := syscall.Pipe2(pipeA[:], 0); err != nil {
		return []byte("rsyscall/tasks/user: pipe: " + err.Error()), nil, 255
	}
	if err := syscall.Pipe2(pipeB[:], 0); err != nil {
		rsyscall.CloseFds(pipeA[:])
		return []byte("rsyscall/tasks/user: pipe: " + err.Error()), nil, 255
	}

	// SIGCHLD alone: fork semantics, so the child gets copies of the fd
	// table and its own filesystem attributes — the unshare's precondition.
	pid, _, errno := syscall.RawSyscall6(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
	if errno != 0 {
		rsyscall.CloseFds(pipeA[:])
		rsyscall.CloseFds(pipeB[:])
		return []byte("rsyscall/tasks/user: fork: " + errno.Error()), nil, int32(errno)
	}
	if pid == 0 {
		childFlow(pipeA, pipeB, exec)
	}

	// Server side of the handoff.
	syscall.Close(pipeA[1])
	syscall.Close(pipeB[0])
	var sig [1]byte
	n, _ := syscall.Read(pipeA[0], sig[:])
	syscall.Close(pipeA[0])
	if n != 1 {
		// The child died before the unshare; reap it and report.
		var st syscall.WaitStatus
		_, _ = syscall.Wait4(int(pid), &st, 0, nil)
		return []byte("rsyscall/tasks/user: unshare child failed (exit " + strconv.Itoa(st.ExitStatus()) + ")"), nil, 255
	}
	if err := writeProcFile(int(pid), "setgroups", deny); err != nil && !errors.Is(err, os.ErrNotExist) {
		// ENOENT: kernels before 3.19 have no setgroups file, and with it
		// absent the deny is implicit.
		abandonChild(int(pid), pipeB)
		return []byte("rsyscall/tasks/user: writing setgroups: " + err.Error()), nil, 255
	}
	if err := writeProcFile(int(pid), "uid_map", uidMap); err != nil {
		abandonChild(int(pid), pipeB)
		return []byte("rsyscall/tasks/user: writing uid_map: " + err.Error()), nil, 255
	}
	if err := writeProcFile(int(pid), "gid_map", gidMap); err != nil {
		abandonChild(int(pid), pipeB)
		return []byte("rsyscall/tasks/user: writing gid_map: " + err.Error()), nil, 255
	}
	if _, err := syscall.Write(pipeB[1], []byte("1")); err != nil {
		syscall.Close(pipeB[1])
		return []byte("rsyscall/tasks/user: releasing the re-exec child: " + err.Error()), nil, 255
	}
	syscall.Close(pipeB[1])

	// Reply by hand over a private copy of the command socket, then close
	// the socket itself: serveConn's own sendReply fails with EBADF, it
	// stops serving, and the process exits — leaving the re-exec'd server
	// as the thread's server.
	handoff, errno := rsyscall.DupFD(serverCommandFD, 512)
	if errno != 0 {
		return []byte("rsyscall/tasks/user: dup for the handoff reply: " + errno.Error()), nil, int32(errno)
	}
	frame := make([]byte, 6) // errno 0, empty body — the reply the client's roundtrip reads
	if _, err := syscall.Write(handoff, frame); err != nil {
		syscall.Close(handoff)
		return []byte("rsyscall/tasks/user: handoff reply: " + err.Error()), nil, 255
	}
	syscall.Close(handoff)
	// serveConn still owes the client a reply for this request; failing its
	// write makes it return, and the process exits with the connection
	// intact for the re-exec'd server.
	syscall.Close(serverCommandFD)
	return nil, nil, 0
}

// childFlow runs in the forked child: unshare, signal, wait for the maps,
// clear CLOEXEC on the command socket, and execve the server. It never
// returns. All failures exit; the forked child must not allocate or run any
// more Go code than these raw syscalls.
func childFlow(pipeA, pipeB [2]int, exec *execBuffers) {
	syscall.Close(pipeA[0])
	syscall.Close(pipeB[1])
	if err := syscall.Unshare(syscall.CLONE_NEWUSER); err != nil {
		code := 255
		if errno, ok := err.(syscall.Errno); ok {
			code = int(errno) & 0xff
		}
		syscall.Exit(code)
	}
	if _, err := syscall.Write(pipeA[1], []byte("1")); err != nil {
		syscall.Exit(255)
	}
	syscall.Close(pipeA[1])
	var sig [1]byte
	if _, err := syscall.Read(pipeB[0], sig[:]); err != nil || sig[0] != '1' {
		syscall.Exit(255)
	}
	syscall.Close(pipeB[0])
	// The command socket must survive the exec for the re-exec'd server.
	if err := rsyscall.SetFD(serverCommandFD, 0); err != nil {
		syscall.Exit(255)
	}
	syscall.RawSyscall6(syscall.SYS_EXECVE, exec.pathPtr(), exec.argvPtr(), exec.envpPtr(), 0, 0, 0)
	syscall.Exit(127)
}

// abandonChild releases a child blocked on the go pipe and reaps it: the
// namespace is half-set-up and the op reports failure.
func abandonChild(pid int, pipeB [2]int) {
	syscall.Close(pipeB[1])
	var st syscall.WaitStatus
	_, _ = syscall.Wait4(pid, &st, 0, nil)
}

// writeProcFile writes one /proc/<pid>/<file> with a single write, the only
// way the kernel accepts map files.
func writeProcFile(pid int, file string, data []byte) error {
	path := "/proc/" + strconv.Itoa(pid) + "/" + file
	fd, err := syscall.Open(path, syscall.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if _, err := syscall.Write(fd, data); err != nil {
		return err
	}
	return nil
}

// handleUsernsInfo reports the server's uid/gid and its parsed id maps.
func handleUsernsInfo(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	rsyscall.CloseFds(fdArgs)
	uidMap, err := readMapFile("/proc/self/uid_map")
	if err != nil {
		return []byte("rsyscall/tasks/user: reading uid_map: " + err.Error()), nil, 255
	}
	gidMap, err := readMapFile("/proc/self/gid_map")
	if err != nil {
		return []byte("rsyscall/tasks/user: reading gid_map: " + err.Error()), nil, 255
	}
	body := binary.LittleEndian.AppendUint32(nil, uint32(syscall.Getuid()))
	body = binary.LittleEndian.AppendUint32(body, uint32(syscall.Getgid()))
	body = appendMapWire(body, uidMap)
	body = appendMapWire(body, gidMap)
	return body, nil, 0
}
