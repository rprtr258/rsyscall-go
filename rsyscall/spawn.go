package rsyscall

import (
	"encoding/binary"
	"syscall"
	"time"
)

// Server-side handlers for the thread lifecycle ops ("Op number registry"):
// 0x01 spawn forks+execs a new server in this server's context
// and hands its main connection back to the parent via SCM_RIGHTS, 0x02
// waitpid polls one child of this server on behalf of a monitor connection,
// and 0x03 exit terminates the server after the current reply.

// handleSpawn forks+execs a fresh server from this server's context using
// syscall.ForkExec — nothing else runs in the forked child before exec —
// with the transmitted socketpair end as the new server's command socket
// (fd 3, where runServer expects it). The reply carries the new pid; the
// parent talks to the new server over its end of the socketpair and adds a
// monitor connection afterwards via attach-monitor (0x09).
func handleSpawn(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 1 || len(payload) == 0 {
		CloseFds(fdArgs)
		return nil, nil, int32(syscall.EINVAL)
	}
	defer syscall.Close(fdArgs[0])
	exe := string(payload)
	env := append(envWithout(serverEnvVar), serverEnvVar+"=1")
	// dir "": the child inherits this server's working directory, which the
	// parent-side Thread.cwd tracks. Stdio 0-2 stay attached so the forked
	// child is never without them; the fd list places the command socket at
	// fd 3 and the fork closes every other inherited descriptor.
	pid, err := syscall.ForkExec(exe, []string{exe}, &syscall.ProcAttr{
		Dir:   "",
		Env:   env,
		Files: []uintptr{0, 1, 2, uintptr(fdArgs[0])},
	})
	if err != nil {
		return nil, nil, Errnum(err)
	}
	return binary.LittleEndian.AppendUint32(nil, uint32(pid)), nil, 0
}

// handleWaitpid waits for a state change of one child of this server. The
// payload is the target pid and the caller's wait flags. Without WNOHANG
// the handler polls: peek with waitid WNOHANG|WNOWAIT plus the event flags
// (WEXITED|WSTOPPED|WCONTINUED), sleep 25 ms between peeks, and once a
// state appears consume it with a blocking waitid unless the caller asked
// for WNOWAIT. The monitor connection serves one request at a time, so the
// poll loop blocks that connection only, never the main connection.
func handleWaitpid(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	pid := int(binary.LittleEndian.Uint32(payload[0:4]))
	flags := int(binary.LittleEndian.Uint32(payload[4:8]))
	if pid <= 0 {
		return nil, nil, int32(syscall.EINVAL)
	}
	flags |= int(WEXITED | WSTOPPED | WCONTINUED)
	for {
		st, ok, errno := waitidPeek(pid, flags)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return nil, nil, int32(errno)
		}
		if ok {
			if flags&int(WNOWAIT) != 0 {
				return st.marshal(), nil, 0
			}
			taken, terrno := waitidTake(pid, flags)
			if terrno != 0 {
				return nil, nil, int32(terrno)
			}
			return taken.marshal(), nil, 0
		}
		if flags&int(WNOHANG) != 0 {
			// One peek per call for WNOHANG callers; nothing pending is
			// reported as the waitid EAGAIN the caller can pass through.
			return nil, nil, int32(syscall.EAGAIN)
		}
		time.Sleep(pollInterval)
	}
}

// handleExit asks the server to terminate: the reply is sent first, then
// serveConn returns and the process exits, closing both connections.
func handleExit(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	s.exitAfterReply = true
	return nil, nil, 0
}
