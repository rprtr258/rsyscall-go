package ssh_test

import (
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"integration/rsyscall"
	"integration/rsyscall/tasks/ssh"
)

// TestMain handles the serve-stdio mode before anything else: the test
// binary is the program started on the remote side, and it must enter
// serving instead of running tests when re-exec'd with the flag. Regular
// runs fall through to rsyscall's server marker and the tests.
func TestMain(m *testing.M) {
	ssh.ServeIfServer()
	rsyscall.ServeIfServer()
	os.Exit(m.Run())
}

// TestStdioServeDirect runs the serve-stdio mode over plain pipes — the
// same transport ssh would give, without ssh itself: the child prints the
// banner, the parent wires the adapter, and the thread serves core ops.
func TestStdioServeDirect(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("locating test binary: %v", err)
	}
	cmd := exec.Command(exe, ssh.ServeStdioFlag)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	var childErr strings.Builder
	cmd.Stderr = &childErr
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting child: %v", err)
	}
	defer func() {
		stdin.Close()
		cmd.Process.Kill()
		cmd.Wait()
	}()
	line, err := bufioReadLine(stdout)
	if err != nil {
		t.Fatalf("reading banner: %v", err)
	}
	if line != ssh.Banner {
		t.Fatalf("banner = %q, want %q", line, ssh.Banner)
	}
	thread, err := ssh.DialStdio(stdin, stdout)
	if err != nil {
		t.Logf("child stderr:\n%s", childErr.String())
		t.Fatalf("wiring stdio thread: %v", err)
	}
	t.Cleanup(func() {
		thread.Exit()
		cmd.Wait()
	})
	// Ops that need no descriptor transfer work in full.
	dir, err := thread.Mkdtemp()
	if err != nil {
		t.Fatalf("mkdtemp over stdio: %v", err)
	}
	if _, err := os.Stat(string(dir)); err != nil {
		t.Fatalf("mkdtemp directory not on disk: %v", err)
	}
	if err := thread.Mkdir(dir.Join("child")); err != nil {
		t.Fatalf("mkdir over stdio: %v", err)
	}
	if _, err := os.Stat(string(dir.Join("child"))); err != nil {
		t.Fatalf("mkdir result not on disk: %v", err)
	}
	// Memory ops work over the stdio transport: they carry addresses, not
	// descriptors. The thread must stay usable afterward.
	p, err := thread.Malloc(64)
	if err != nil {
		t.Fatalf("malloc over stdio: %v", err)
	}
	if err := p.Write([]byte("stdio hello")); err != nil {
		t.Fatalf("pointer write over stdio: %v", err)
	}
	got, err := p.Read(11)
	if err != nil || string(got) != "stdio hello" {
		t.Fatalf("read back = %q, %v", got, err)
	}
	if err := thread.Mkdir(dir.Join("after")); err != nil {
		t.Fatalf("thread unusable after memory ops: %v", err)
	}
}

// TestSSHThreadToLoopback runs a server on this host through real ssh. It
// skips wherever `ssh localhost` is unavailable (no sshd, no keys).
func TestSSHThreadToLoopback(t *testing.T) {
	if err := exec.Command("ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
		"localhost", "true").Run(); err != nil {
		t.Skipf("ssh to localhost unavailable: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("locating test binary: %v", err)
	}
	// The remote side must find the binary at the same path; loopback
	// shares the filesystem.
	thread, err := ssh.SSHThread("localhost", exe)
	if err != nil {
		t.Fatalf("SSHThread: %v", err)
	}
	t.Cleanup(func() { thread.Exit() })
	dir, err := thread.Mkdtemp()
	if err != nil {
		t.Fatalf("mkdtemp over ssh: %v", err)
	}
	if _, err := os.Stat(string(dir)); err != nil {
		t.Fatalf("mkdtemp directory not on disk over loopback ssh: %v", err)
	}
	// Memory ops run in the remote server; over loopback the directory it
	// created is visible from this process too.
	p, err := thread.Malloc(64)
	if err != nil {
		t.Fatalf("malloc over ssh: %v", err)
	}
	if err := p.Write([]byte("remote hello")); err != nil {
		t.Fatalf("write over ssh: %v", err)
	}
	got, err := p.Read(12)
	if err != nil || string(got) != "remote hello" {
		t.Fatalf("read over ssh = %q, %v", got, err)
	}
}

func bufioReadLine(r io.Reader) (string, error) {
	buf := make([]byte, 0, 64)
	one := make([]byte, 1)
	for {
		n, err := r.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				return strings.TrimRight(string(buf), "\r"), nil
			}
			buf = append(buf, one[0])
		}
		if err != nil {
			return string(buf), err
		}
	}
}
