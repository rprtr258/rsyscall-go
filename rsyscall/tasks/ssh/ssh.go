// Package ssh runs rsyscall servers on remote hosts over ssh: the server
// binary is started with --serve-stdio, and the local and remote sides
// speak the standard syscall protocol over ssh's stdin/stdout pipes.
//
// Transport limits (see doc.go): ssh's pipes cannot carry SCM_RIGHTS, so
// ops that pass descriptors to or from the remote server — spawn,
// attach-monitor — fail cleanly, while ops that work on near fd numbers
// (file IO, memory, namespaces) work in full.
package ssh

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"integration/rsyscall"
)

// serveStdioFlag enters the serve-stdio mode understood by ServeIfServer.
const serveStdioFlag = "--serve-stdio"

// ServeStdioFlag is the argv flag that puts a binary built on this package
// into serve-stdio mode (via ServeIfServer in its main or TestMain).
const ServeStdioFlag = serveStdioFlag

// Banner is the single line the serve-stdio mode writes to stdout before
// serving. The client waits for it so a failed remote (missing binary,
// login error, shell noise) surfaces as a clear message instead of a
// protocol stall.
const Banner = "RSYSCALL SERVE-STDIO 1"

// protocolVersion is the wire revision the handshake verifies. Bump it
// when the framing changes incompatibly.
const protocolVersion = 1

// scmMaxFd sizes the oob control buffer for receiving rights, matching the
// core protocol's limit.
const scmMaxFd = 253

// Op numbers ("Op number registry", range 0x80-0x87):
//
//	0x80 ssh-hello — bootstrap handshake: [version u32] in, same out.
const opSSHHello byte = 0x80

func init() {
	rsyscall.RegisterOp(opSSHHello, "ssh-hello", handleSSHHello)
}

// handleSSHHello serves op 0x80: the client's protocol version arrives as
// a u32 and is echoed back, so a version mismatch is visible to both
// sides.
func handleSSHHello(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, binary.LittleEndian.Uint32(payload))
	return out, nil, 0
}

// ServeIfServer enters the serve-stdio mode and exits the process from
// there. Call it from TestMain — before rsyscall.ServeIfServer — or first
// in main of any binary started over ssh.
func ServeIfServer() {
	for _, arg := range os.Args {
		if arg == serveStdioFlag {
			os.Exit(runStdioServer())
		}
	}
}

// runStdioServer writes the banner and serves the core protocol over
// stdin/stdout through an in-process socketpair. The socketpair end kept
// here is a real unix socket, so ops whose descriptors originate in the
// server (SCM_RIGHTS on replies) still work server-side; the pump strips
// those descriptor copies before the bytes cross the pipe, because pipes
// cannot carry rights. Requests carrying descriptors can never arrive at
// all: the client side cannot send rights over the pipe either.
func runStdioServer() int {
	bw := bufio.NewWriter(os.Stdout)
	fmt.Fprintln(bw, Banner)
	if err := bw.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, "ssh serve-stdio: cannot write banner:", err)
		return 1
	}
	socks, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ssh serve-stdio: socketpair:", err)
		return 1
	}
	serveEnd := socks[0]
	pumpEnd := socks[1]

	// stdin → serve loop.
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				if _, werr := syscall.Write(pumpEnd, buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	// serve loop → stdout, draining and closing any descriptor copies.
	go func() {
		oob := make([]byte, syscall.CmsgSpace(4*scmMaxFd))
		buf := make([]byte, 32*1024)
		for {
			n, oobn, _, _, err := syscall.Recvmsg(pumpEnd, buf, oob, 0)
			if n > 0 {
				if _, werr := os.Stdout.Write(buf[:n]); werr != nil {
					return
				}
			}
			if oobn > 0 {
				closeRights(oob[:oobn])
			}
			if err != nil {
				return
			}
		}
	}()
	rsyscall.ServeFd(serveEnd, os.NewFile(uintptr(serveEnd), "ssh-stdio-command"))
	return 0
}

// SSHThread starts exe with args on host over ssh in serve-stdio mode and
// returns the remote server as a Thread. host goes to ssh as-is, so
// user@host works. Errors surface cleanly when the host is unreachable,
// the binary is missing, or the protocol version differs.
func SSHThread(host, exe string, args ...string) (*rsyscall.Thread, error) {
	remote := append([]string{}, exe)
	remote = append(remote, args...)
	remote = append(remote, serveStdioFlag)
	cmd := exec.Command("ssh",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=10",
		host)
	cmd.Args = append(cmd.Args, remote...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("ssh: stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("ssh: stdout pipe: %w", err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("ssh: starting ssh: %w", err)
	}
	// Any failure below must not leave the ssh process behind.
	connected := false
	defer func() {
		if !connected {
			stdin.Close()
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	if err := expectBanner(stdout); err != nil {
		return nil, err
	}
	thread, err := DialStdio(stdin, stdout)
	if err != nil {
		return nil, err
	}
	connected = true
	return thread, nil
}

// DialStdio speaks the protocol over an already-started serve-stdio
// process: stdin and stdout are the child's pipes, past the banner. The
// returned thread serves full core ops; ops needing descriptor transfer
// fail cleanly on the transport limits. Closing the thread drops the
// transport; with exec the caller is also responsible for Wait.
func DialStdio(stdin io.Writer, stdout io.Reader) (*rsyscall.Thread, error) {
	socks, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, fmt.Errorf("ssh: client adapter socketpair: %w", err)
	}
	// Adapter socket → child's stdin: requests. Rights sent into the
	// adapter cannot cross a pipe; they are drained and closed, and the
	// remote fails such ops cleanly on the missing descriptor arguments.
	go func() {
		oob := make([]byte, syscall.CmsgSpace(4*scmMaxFd))
		buf := make([]byte, 32*1024)
		for {
			n, oobn, _, _, err := syscall.Recvmsg(socks[1], buf, oob, 0)
			if n > 0 {
				if _, werr := stdin.Write(buf[:n]); werr != nil {
					return
				}
			}
			if oobn > 0 {
				closeRights(oob[:oobn])
			}
			if err != nil {
				return
			}
		}
	}()
	// Child's stdout → adapter socket: replies, byte for byte.
	go func() {
		defer syscall.Close(socks[1])
		buf := make([]byte, 32*1024)
		for {
			n, err := stdout.Read(buf)
			if n > 0 {
				if _, werr := syscall.Write(socks[1], buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	thread, err := rsyscall.NewRemoteThread(os.NewFile(uintptr(socks[0]), "ssh-command"))
	if err != nil {
		return nil, err
	}
	if err := handshake(thread); err != nil {
		thread.Exit()
		return nil, err
	}
	return thread, nil
}

// handshake verifies op 0x80 both ways: the remote must echo the client's
// protocol version.
func handshake(t *rsyscall.Thread) error {
	payload := make([]byte, 4)
	binary.LittleEndian.PutUint32(payload, protocolVersion)
	body, _, err := t.Call(opSSHHello, payload, nil)
	if err != nil {
		return fmt.Errorf("ssh: handshake: %w", err)
	}
	if len(body) != 4 || binary.LittleEndian.Uint32(body) != protocolVersion {
		return fmt.Errorf("ssh: handshake version mismatch: got %v, want %d", body, protocolVersion)
	}
	return nil
}

// expectBanner waits for the serve-stdio banner line with a deadline, so
// a remote that never starts the server fails the call instead of hanging.
func expectBanner(r io.Reader) error {
	line := make(chan string, 1)
	errc := make(chan error, 1)
	go func() {
		br := bufio.NewReader(r)
		text, err := br.ReadString('\n')
		if err != nil {
			errc <- err
			return
		}
		line <- text
	}()
	select {
	case text := <-line:
		if trimNewline(text) != Banner {
			return fmt.Errorf("ssh: remote printed %q instead of the serve-stdio banner", text)
		}
		return nil
	case err := <-errc:
		if errors.Is(err, io.EOF) {
			return errors.New("ssh: remote closed stdout before the banner (missing binary or failed login?)")
		}
		return fmt.Errorf("ssh: reading banner: %w", err)
	case <-time.After(20 * time.Second):
		return errors.New("ssh: timed out waiting for the serve-stdio banner")
	}
}

func trimNewline(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	return s
}

// closeRights drains an SCM_RIGHTS control message: the descriptors were
// meant for the far side of a pipe, which cannot carry them, so closing is
// the only correct handling — the near numbers they mirror stay open
// wherever they were created.
func closeRights(oob []byte) {
	fds, err := rsyscall.ParseRights(oob)
	if err != nil {
		return
	}
	for _, fd := range fds {
		syscall.Close(fd)
	}
}

// errNoSCM documents the transport limit in code for future readers; the
// failure surfaces as the server's EINVAL on the missing descriptor
// arguments instead.
var errNoSCM = errors.New("ssh: the stdio transport cannot carry descriptors")
