package rsyscall

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"integration/trio"
)

// ppidOf returns the parent pid of a live process from /proc.
func ppidOf(t *testing.T, pid int) int {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatalf("reading /proc/%d/status: %v", pid, err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "PPid:") {
			n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "PPid:")))
			if err != nil {
				t.Fatalf("parsing PPid of %d: %v", pid, err)
			}
			return n
		}
	}
	t.Fatalf("no PPid line in /proc/%d/status", pid)
	return 0
}

// TestCloneTopology checks that cloning follows the execution model: a
// clone of a remote thread is a child of that thread's server, a clone of
// that clone a child of the child, and a local clone a direct child of
// this process.
func TestCloneTopology(t *testing.T) {
	parent := UseThread(t)
	child, err := parent.Clone()
	if err != nil {
		t.Fatalf("cloning remote thread: %v", err)
	}
	t.Cleanup(func() { child.dispose() })
	if child.c.pid == 0 {
		t.Fatal("spawn op returned pid 0")
	}
	if got := ppidOf(t, child.c.pid); got != parent.c.pid {
		t.Fatalf("child server ppid = %d, want forker server pid %d", got, parent.c.pid)
	}
	grandchild, err := child.Clone()
	if err != nil {
		t.Fatalf("cloning from the remote child: %v", err)
	}
	t.Cleanup(func() { grandchild.dispose() })
	if got := ppidOf(t, grandchild.c.pid); got != child.c.pid {
		t.Fatalf("grandchild server ppid = %d, want %d", got, child.c.pid)
	}
	local, err := LocalThread.Clone()
	if err != nil {
		t.Fatalf("cloning local thread: %v", err)
	}
	t.Cleanup(func() { local.dispose() })
	if got := ppidOf(t, local.c.pid); got != os.Getpid() {
		t.Fatalf("local clone ppid = %d, want this process %d", got, os.Getpid())
	}
	// The clone inherits the working directory.
	if child.cwd != parent.cwd {
		t.Fatalf("child cwd %q, want %q", child.cwd, parent.cwd)
	}
}

// TestMonitorSpawnCheck runs clean and unclean children through the
// monitor and checks their exit states.
func TestMonitorSpawnCheck(t *testing.T) {
	thread := UseThread(t)
	mon := NewMonitor(trio.New())
	p, err := mon.Spawn(thread, Command{Path: "/bin/sh", Args: []string{"-c", "exit 0"}})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if err := p.Check(); err != nil {
		t.Fatalf("clean child check: %v", err)
	}
	p2, err := mon.Spawn(thread, Command{Path: "/bin/sh", Args: []string{"-c", "exit 7"}})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	var ue *UncleanExit
	if err := p2.Check(); !errors.As(err, &ue) || ue.Returncode != 7 {
		t.Fatalf("unclean child check: got %v, want returncode 7", err)
	}
}

// TestExecCheck covers the Exec path of the same contract.
func TestExecCheck(t *testing.T) {
	thread := UseThread(t)
	proc, err := thread.Exec(Command{Path: "/bin/sh", Args: []string{"-c", "exit 0"}})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if err := proc.Check(); err != nil {
		t.Fatalf("clean exec check: %v", err)
	}
	thread2 := UseThread(t)
	proc2, err := thread2.Exec(Command{Path: "/bin/sh", Args: []string{"-c", "exit 3"}})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	var ue *UncleanExit
	if err := proc2.Check(); !errors.As(err, &ue) || ue.Returncode != 3 {
		t.Fatalf("unclean exec check: got %v, want returncode 3", err)
	}
}

// TestKill kills a spawned child and expects the signal death reported.
func TestKill(t *testing.T) {
	thread := UseThread(t)
	mon := NewMonitor(trio.New())
	p, err := mon.Spawn(thread, Command{Path: "/bin/sleep", Args: []string{"100"}})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if err := p.Kill(); err != nil {
		t.Fatalf("kill: %v", err)
	}
	var ue *UncleanExit
	if err := p.Check(); !errors.As(err, &ue) || ue.Returncode != -int(syscall.SIGKILL) {
		t.Fatalf("killed child check: got %v, want SIGKILL death", err)
	}
}

// TestKillpg signals a child's own process group, and refuses to run
// against a child that shares the forker's group.
func TestKillpg(t *testing.T) {
	setsid, err := exec.LookPath("setsid")
	if err != nil {
		t.Skip("setsid not available")
	}
	thread := UseThread(t)
	mon := NewMonitor(trio.New())
	p, err := mon.Spawn(thread, Command{Path: Path(setsid), Args: []string{"sleep", "100"}})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	// The setsid binary needs a moment to put the child into its own
	// session; killpg refuses to run while the child still shares the
	// forker's group.
	fpgid, err := getpgid(thread.c.pid)
	if err != nil {
		t.Fatalf("getpgid of forker: %v", err)
	}
	waitOwnGroup := func() {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			pgid, err := getpgid(p.pid)
			if err != nil {
				t.Fatalf("getpgid of child: %v", err)
			}
			if pgid != fpgid {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("child %d never left the forker's group %d", p.pid, fpgid)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitOwnGroup()
	if err := p.Killpg(); err != nil {
		t.Fatalf("killpg: %v", err)
	}
	var ue *UncleanExit
	if err := p.Check(); !errors.As(err, &ue) || ue.Returncode != -int(syscall.SIGKILL) {
		t.Fatalf("killpg child check: got %v, want SIGKILL death", err)
	}
	p2, err := mon.Spawn(thread, Command{Path: "/bin/sleep", Args: []string{"100"}})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if err := p2.Killpg(); err == nil {
		t.Fatal("killpg on a child sharing the forker's group did not fail")
	}
	if err := thread.ping(); err != nil {
		t.Fatalf("forker was killed by killpg: %v", err)
	}
	if err := p2.Kill(); err != nil {
		t.Fatalf("kill: %v", err)
	}
	if err := p2.Check(); err == nil {
		t.Fatal("killed child check succeeded")
	}
}

// TestExit exits a thread's server and proves it is gone and reaped.
func TestExit(t *testing.T) {
	thread := UseThread(t)
	pid := thread.c.pid
	if err := thread.Exit(); err != nil {
		t.Fatalf("exit: %v", err)
	}
	if err := thread.ping(); !errors.Is(err, errThreadDead) {
		t.Fatalf("ping after exit: got %v, want thread-dead error", err)
	}
	st, err := LocalThread.waitChild(pid).reapAndReturn()
	if err != nil {
		t.Fatalf("reaping exited server: %v", err)
	}
	if st.Kind != ChildExited || st.ExitCode != 0 {
		t.Fatalf("exited server state %+v, want clean exit", st)
	}
	if err := thread.Exit(); err == nil {
		t.Fatal("second exit succeeded")
	}
}

// TestRun covers the clone+spawn+check convenience, clean, unclean, and
// failing to start, on both the local and a remote thread.
func TestRun(t *testing.T) {
	if err := LocalThread.Run(Command{Path: "/bin/true"}); err != nil {
		t.Fatalf("local run: %v", err)
	}
	var ue *UncleanExit
	err := LocalThread.Run(Command{Path: "/bin/sh", Args: []string{"-c", "exit 5"}})
	if !errors.As(err, &ue) || ue.Returncode != 5 {
		t.Fatalf("local unclean run: got %v, want returncode 5", err)
	}
	if err := LocalThread.Run(Command{Path: "/nonexistent-binary-xyz"}); err == nil {
		t.Fatal("local run of missing binary succeeded")
	}
	thread := UseThread(t)
	if err := thread.Run(Command{Path: "/bin/true"}); err != nil {
		t.Fatalf("remote run: %v", err)
	}
}

// TestEnvAndArgsReachChild verifies that Command.Env and the argument
// vector reach the exec'd program.
func TestEnvAndArgsReachChild(t *testing.T) {
	thread := UseThread(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	mon := NewMonitor(trio.New())
	p, err := mon.Spawn(thread, Command{
		Path: "/bin/sh",
		Args: []string{"-c", `printf '%s|%s' "$FOO" "$1" > ` + out, "sh", "argvalue"},
		Env:  []string{"FOO=envvalue"},
	})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if err := p.Check(); err != nil {
		t.Fatalf("env/args child: %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("reading child output: %v", err)
	}
	if string(got) != "envvalue|argvalue" {
		t.Fatalf("child saw %q, want %q", got, "envvalue|argvalue")
	}
}

// TestInShellForm runs a command through the shell, where redirection and
// variable expansion in the argument vector take effect.
func TestInShellForm(t *testing.T) {
	thread := UseThread(t)
	out := filepath.Join(t.TempDir(), "out")
	mon := NewMonitor(trio.New())
	cmd := Command{
		Path: "printf",
		Args: []string{"%s", "$FOO", ">", out},
		Env:  []string{"FOO=shellform"},
	}.InShellForm()
	if cmd.Path != "/bin/sh" {
		t.Fatalf("InShellForm path %q, want /bin/sh", cmd.Path)
	}
	p, err := mon.Spawn(thread, cmd)
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if err := p.Check(); err != nil {
		t.Fatalf("shell form child: %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("reading child output: %v", err)
	}
	if string(got) != "shellform" {
		t.Fatalf("shell form output %q, want %q", got, "shellform")
	}
}

// TestExecInstallsMultipleFds execs with several fds at once: they must
// land at 3, 4, 5, ... in order even though the server's runtime keeps its
// own fds there, which the exec path relocates instead of refusing.
func TestExecInstallsMultipleFds(t *testing.T) {
	thread := UseThread(t)
	out := filepath.Join(t.TempDir(), "out")
	var fds []*FileDescriptor
	for _, text := range []string{"one", "two"} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("pipe: %v", err)
		}
		if _, err := w.WriteString(text); err != nil {
			t.Fatalf("writing pipe: %v", err)
		}
		// the child's cat must see EOF, so the write end goes now
		if err := w.Close(); err != nil {
			t.Fatalf("closing pipe write end: %v", err)
		}
		rf := r
		t.Cleanup(func() { rf.Close() })
		fds = append(fds, LocalThread.InheritFD(int(rf.Fd())))
	}
	mon := NewMonitor(trio.New())
	p, err := mon.Spawn(thread, Command{
		Path: "/bin/sh",
		Args: []string{"-c", `printf '%s/%s' "$(cat <&3)" "$(cat <&4)" > ` + out, "sh"},
		Fds:  fds,
	})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if err := p.Check(); err != nil {
		t.Fatalf("multi-fd child: %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("reading child output: %v", err)
	}
	if string(got) != "one/two" {
		t.Fatalf("child saw %q, want %q", got, "one/two")
	}
}

// TestEnvOverridesInherited verifies that Command.Env overrides inherited
// variables last-wins and leaves no duplicate entries: a duplicate-key
// environ silently keeps the inherited value in Go and glibc children.
// /proc/$$/environ holds the shell's raw exec-time environment, before any
// later normalization, so the exec'd environment itself is what's checked.
func TestEnvOverridesInherited(t *testing.T) {
	t.Setenv("FOO", "inherited")
	thread := UseThread(t)
	out := filepath.Join(t.TempDir(), "out")
	mon := NewMonitor(trio.New())
	p, err := mon.Spawn(thread, Command{
		Path: "/bin/sh",
		Args: []string{"-c", "cat /proc/$$/environ > " + out, "sh"},
		Env:  []string{"FOO=overridden"},
	})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if err := p.Check(); err != nil {
		t.Fatalf("env-override child: %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("reading child environ: %v", err)
	}
	var foos []string
	for _, kv := range strings.Split(strings.TrimRight(string(got), "\x00"), "\x00") {
		if strings.HasPrefix(kv, "FOO=") {
			foos = append(foos, kv)
		}
	}
	if !slices.Equal(foos, []string{"FOO=overridden"}) {
		t.Fatalf("child FOO entries %q, want exactly [FOO=overridden]", foos)
	}
}

// TestOrphanReparent exercises the local fallback: the forking thread's
// server exits, the child reparents to this process (subreaper), and the
// monitor still reaps it.
func TestOrphanReparent(t *testing.T) {
	forker := UseThread(t)
	mon := NewMonitor(trio.New())
	p, err := mon.Spawn(forker, Command{Path: "/bin/sleep", Args: []string{"100"}})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	pid := p.pw.pid
	if got := ppidOf(t, pid); got != forker.c.pid {
		t.Fatalf("orphan ppid %d, want forker server pid %d", got, forker.c.pid)
	}
	// Dispose ends the forker's server; the orphan reparents to this
	// process, the only subreaper in the tree.
	forker.dispose()
	if got := ppidOf(t, pid); got != os.Getpid() {
		t.Fatalf("orphan ppid after forker exit %d, want this process %d", got, os.Getpid())
	}
	if err := p.Kill(); err != nil {
		t.Fatalf("kill orphan: %v", err)
	}
	var ue *UncleanExit
	if err := p.Check(); !errors.As(err, &ue) || ue.Returncode != -int(syscall.SIGKILL) {
		t.Fatalf("orphan check: got %v, want SIGKILL death", err)
	}
}

// TestWaitpidStates walks a child through stop, continue, and kill, reading
// the states with Waitpid and the flag surface.
func TestWaitpidStates(t *testing.T) {
	thread := UseThread(t)
	mon := NewMonitor(trio.New())
	p, err := mon.Spawn(thread, Command{Path: "/bin/sh", Args: []string{"-c", "kill -STOP $$; exec sleep 30"}})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	st, err := p.Waitpid(WSTOPPED)
	if err != nil {
		t.Fatalf("waitpid stopped: %v", err)
	}
	if st.Kind != ChildStopped || st.Signal != int(syscall.SIGSTOP) {
		t.Fatalf("stopped state %+v, want SIGSTOP", st)
	}
	if err := syscall.Kill(st.Pid, syscall.SIGCONT); err != nil {
		t.Fatalf("continuing child: %v", err)
	}
	st, err = p.Waitpid(WCONTINUED)
	if err != nil {
		t.Fatalf("waitpid continued: %v", err)
	}
	if st.Kind != ChildContinued {
		t.Fatalf("continued state %+v, want ChildContinued", st)
	}
	if err := p.Kill(); err != nil {
		t.Fatalf("kill: %v", err)
	}
	var ue *UncleanExit
	if err := p.Check(); !errors.As(err, &ue) || ue.Returncode != -int(syscall.SIGKILL) {
		t.Fatalf("final check: got %v, want SIGKILL death", err)
	}
}

// TestWaitpidWnohang reports EAGAIN for a WNOHANG wait on a live child and
// the exit once it dies.
func TestWaitpidWnohang(t *testing.T) {
	thread := UseThread(t)
	mon := NewMonitor(trio.New())
	p, err := mon.Spawn(thread, Command{Path: "/bin/sleep", Args: []string{"30"}})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if _, err := p.Waitpid(WNOHANG, WEXITED); !errors.Is(err, syscall.EAGAIN) {
		t.Fatalf("wnohang on live child: got %v, want EAGAIN", err)
	}
	if err := p.Kill(); err != nil {
		t.Fatalf("kill: %v", err)
	}
	st, err := p.Waitpid(WEXITED)
	if err != nil {
		t.Fatalf("waitpid after kill: %v", err)
	}
	if st.Kind != ChildExited || st.ExitCode != -int(syscall.SIGKILL) {
		t.Fatalf("post-kill state %+v, want SIGKILL death", st)
	}
}

// TestStdinStdoutStderr returns handles on the inherited stdio fds.
func TestStdinStdoutStderr(t *testing.T) {
	thread := UseThread(t)
	for i, handle := range []*FileDescriptor{thread.Stdin(), thread.Stdout(), thread.Stderr()} {
		if handle.near != i {
			t.Fatalf("stdio handle %d has near fd %d", i, handle.near)
		}
	}
	if _, err := thread.Stdout().Dup(); err != nil {
		t.Fatalf("dup of stdout handle: %v", err)
	}
}
