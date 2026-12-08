package siglib_test

import (
	"errors"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"integration/rsyscall"
	"integration/rsyscall/siglib"
)

// shExit execs /bin/sh in a fresh thread with fd as descriptor 3, running
// script; it returns the shell's exit status. The shell performs real
// syscalls against the descriptor, which is how tests assert what a
// created descriptor is in the server's fd table.
func shExit(t *testing.T, fd *rsyscall.FileDescriptor, script string) int {
	t.Helper()
	worker := rsyscall.UseThread(t)
	proc, err := worker.Exec(rsyscall.Command{
		Path: "/bin/sh",
		Args: []string{"-c", script},
		Fds:  []*rsyscall.FileDescriptor{fd},
	})
	if err != nil {
		t.Fatalf("exec /bin/sh in the worker thread: %v", err)
	}
	if err := proc.Check(); err != nil {
		var unclean *rsyscall.UncleanExit
		if errors.As(err, &unclean) {
			return unclean.Returncode
		}
		t.Fatalf("sh %q: %v", script, err)
	}
	return 0
}

// fdOpenInTask asserts the descriptor exists in its owning task's fd
// table, by having a shell stat /proc/self/fd/3.
func fdOpenInTask(t *testing.T, fd *rsyscall.FileDescriptor) {
	t.Helper()
	if got := shExit(t, fd, "test -e /proc/self/fd/3"); got != 0 {
		t.Fatalf("descriptor missing from the task's fd table: test -e /proc/self/fd/3 exited %d", got)
	}
}

// requireBin skips the test when a helper program is unavailable.
func requireBin(t *testing.T, name string) {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		t.Skipf("%s not found", name)
	}
}

func TestSigset(t *testing.T) {
	usr1 := syscall.SIGUSR1
	usr2 := syscall.SIGUSR2
	var s siglib.Sigset
	if !s.Empty() || s != siglib.EmptySigset() {
		t.Fatal("zero Sigset is not empty")
	}
	s = siglib.NewSigset(usr1, usr2)
	if !s.Contains(usr1) || !s.Contains(usr2) {
		t.Fatal("NewSigset members missing")
	}
	if s.Contains(syscall.SIGTERM) {
		t.Fatal("unrelated signal in set")
	}
	s = s.Delete(usr1)
	if s.Contains(usr1) || !s.Contains(usr2) {
		t.Fatal("Delete removed the wrong bit")
	}
	full := siglib.FullSigset()
	for _, sig := range []syscall.Signal{1, 15, 34, 64} {
		if !full.Contains(sig) {
			t.Fatalf("FullSigset lacks signal %d", sig)
		}
	}
	if full.Delete(usr1).Contains(usr1) {
		t.Fatal("Delete had no effect")
	}
	// Wire form: one 8-byte little-endian kernel sigset word. Signal S is
	// bit S-1: SIGUSR1=10 → bit 9 (byte 1, bit 1), SIGUSR2=12 → bit 11
	// (byte 1, bit 3), so byte 1 = 0b0000_1010.
	if s.Size() != 8 {
		t.Fatalf("Sigset.Size = %d, want 8", s.Size())
	}
	b := siglib.NewSigset(usr1, usr2).Marshal()
	if len(b) != 8 || b[0] != 0x00 || b[1] != 0x0A {
		t.Fatalf("Sigset.Marshal = %v, want byte 1 = 0x0A", b)
	}
	var back siglib.Sigset
	if err := back.Unmarshal(b); err != nil {
		t.Fatalf("Sigset.Unmarshal: %v", err)
	}
	if back != siglib.NewSigset(usr1, usr2) {
		t.Fatalf("sigset roundtrip: got %#x", uint64(back))
	}
	if err := back.Unmarshal([]byte{1, 2, 3}); err == nil {
		t.Fatal("short sigset unmarshal did not fail")
	}
	// Mutators reject signals a 64-bit set cannot hold.
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("Add of signal 65 did not panic")
			}
		}()
		siglib.EmptySigset().Add(syscall.Signal(65))
	}()
}

func TestSigprocmaskRemote(t *testing.T) {
	thread := rsyscall.UseThread(t)

	// Relative assertions only: the mask may carry bits from whatever ran
	// before, so each step checks only the bit it just changed, and the
	// change is undone exactly via SigSetmask with the returned old set.
	old, err := siglib.Sigprocmask(thread, siglib.SigBlock, siglib.NewSigset(syscall.SIGWINCH))
	if err != nil {
		t.Fatalf("blocking SIGWINCH: %v", err)
	}
	if old.Contains(syscall.SIGWINCH) {
		t.Fatal("SIGWINCH was already blocked before the test")
	}
	old2, err := siglib.Sigprocmask(thread, siglib.SigBlock, siglib.NewSigset(syscall.SIGWINCH))
	if err != nil {
		t.Fatalf("blocking SIGWINCH again: %v", err)
	}
	if !old2.Contains(syscall.SIGWINCH) {
		t.Fatal("old set did not record the first block")
	}
	if _, err := siglib.Sigprocmask(thread, siglib.SigSetmask, old); err != nil {
		t.Fatalf("restoring the mask: %v", err)
	}
	restored, err := siglib.Sigprocmask(thread, siglib.SigBlock, siglib.EmptySigset())
	if err != nil {
		t.Fatalf("mask probe: %v", err)
	}
	if restored.Contains(syscall.SIGWINCH) {
		t.Fatal("mask was not restored")
	}
	// A bogus how arrives as EINVAL through the wire.
	if _, err := siglib.Sigprocmask(thread, 99, siglib.EmptySigset()); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("sigprocmask how=99: got %v, want EINVAL", err)
	}
}

// TestSigprocmaskLocal exercises the direct-syscall path and restores the
// process mask exactly; it must not run in parallel with tests that clone
// servers, since exec'd servers inherit this process's mask.
func TestSigprocmaskLocal(t *testing.T) {
	old, err := siglib.Sigprocmask(rsyscall.LocalThread, siglib.SigBlock, siglib.NewSigset(syscall.SIGWINCH))
	if err != nil {
		t.Fatalf("blocking SIGWINCH locally: %v", err)
	}
	defer func() {
		if _, err := siglib.Sigprocmask(rsyscall.LocalThread, siglib.SigSetmask, old); err != nil {
			t.Errorf("restoring the local mask: %v", err)
		}
	}()
	old2, err := siglib.Sigprocmask(rsyscall.LocalThread, siglib.SigBlock, siglib.NewSigset(syscall.SIGWINCH))
	if err != nil {
		t.Fatalf("blocking SIGWINCH locally again: %v", err)
	}
	if !old2.Contains(syscall.SIGWINCH) {
		t.Fatal("local old set did not record the block")
	}
}

func TestKillSig0ChecksExistence(t *testing.T) {
	thread := rsyscall.UseThread(t)
	// Signal 0 sends nothing; the call succeeding proves the kill op
	// reached a live server and its reply came back.
	if err := siglib.Kill(thread, 0); err != nil {
		t.Fatalf("kill(t, 0): %v", err)
	}
}

// TestKillIgnoredSignal proves kill delivered a signal the task shrugged
// off: SIGWINCH is ignored by Go programs and has ignore as its kernel
// default action, so the server must keep serving after the kill.
func TestKillIgnoredSignal(t *testing.T) {
	thread := rsyscall.UseThread(t)
	if _, err := siglib.Sigprocmask(thread, siglib.SigBlock, siglib.NewSigset(syscall.SIGWINCH)); err != nil {
		t.Fatalf("blocking SIGWINCH: %v", err)
	}
	if err := siglib.Kill(thread, syscall.SIGWINCH); err != nil {
		t.Fatalf("kill(t, SIGWINCH): %v", err)
	}
	if _, err := siglib.ClockGettime(thread, siglib.ClockMonotonic); err != nil {
		t.Fatalf("thread stopped serving after an ignored-signal kill: %v", err)
	}
}

func TestKillSigkill(t *testing.T) {
	thread := rsyscall.UseThread(t)
	if err := siglib.Kill(thread, syscall.SIGKILL); err == nil {
		t.Fatal("kill(t, SIGKILL) returned no error: the reply should be unreachable on a dead server")
	}
	// The server is gone; every further op fails.
	if _, err := siglib.ClockGettime(thread, siglib.ClockMonotonic); err == nil {
		t.Fatal("clock-gettime on a SIGKILLed thread's server succeeded")
	}
}

func TestSignalfd(t *testing.T) {
	requireBin(t, "sh")
	thread := rsyscall.UseThread(t)
	mask := siglib.NewSigset(syscall.SIGWINCH)

	fd, err := siglib.Signalfd(thread, mask, 0)
	if err != nil {
		t.Fatalf("signalfd: %v", err)
	}
	fdOpenInTask(t, fd)
	if err := fd.Close(); err != nil {
		t.Fatalf("closing signalfd: %v", err)
	}

	nb, err := siglib.Signalfd(thread, mask, siglib.SfdNonblock|siglib.SfdCloexec)
	if err != nil {
		t.Fatalf("signalfd with SFD_NONBLOCK|SFD_CLOEXEC: %v", err)
	}
	fdOpenInTask(t, nb)
	if err := nb.Close(); err != nil {
		t.Fatalf("closing second signalfd: %v", err)
	}
	// Unknown flag bits reach the kernel and come back as EINVAL.
	if _, err := siglib.Signalfd(thread, mask, 0x80000000); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("signalfd flags=0x80000000: got %v, want EINVAL", err)
	}
}

func TestEventfd(t *testing.T) {
	requireBin(t, "sh")
	thread := rsyscall.UseThread(t)

	fd, err := siglib.Eventfd(thread, 7, 0)
	if err != nil {
		t.Fatalf("eventfd: %v", err)
	}
	fdOpenInTask(t, fd)
	if err := fd.Close(); err != nil {
		t.Fatalf("closing eventfd: %v", err)
	}
	nb, err := siglib.Eventfd(thread, 0, siglib.EfdNonblock)
	if err != nil {
		t.Fatalf("eventfd with EFD_NONBLOCK: %v", err)
	}
	fdOpenInTask(t, nb)
	if err := nb.Close(); err != nil {
		t.Fatalf("closing nonblocking eventfd: %v", err)
	}
	if _, err := siglib.Eventfd(thread, 0, 0x80000000); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("eventfd flags=0x80000000: got %v, want EINVAL", err)
	}
}

func TestTimerfd(t *testing.T) {
	requireBin(t, "sh")
	requireBin(t, "timeout")
	requireBin(t, "dd")
	thread := rsyscall.UseThread(t)

	tfd, err := siglib.TimerfdCreate(thread, siglib.ClockMonotonic, 0)
	if err != nil {
		t.Fatalf("timerfd-create: %v", err)
	}
	// The first Settime returns the disarmed setting.
	old, err := tfd.Settime(0, siglib.Itimerspec{Value: nsecOf(50 * time.Millisecond)})
	if err != nil {
		t.Fatalf("timerfd-settime: %v", err)
	}
	if old.Interval != (siglib.Timespec{}) || old.Value != (siglib.Timespec{}) {
		t.Fatalf("first Settime returned a nonzero old setting: %+v", old)
	}
	// A second Settime returns the previous setting, proving both wire
	// directions of the itimerspec and the kernel's remembered state.
	old, err = tfd.Settime(0, siglib.Itimerspec{
		Interval: nsecOf(100 * time.Millisecond),
		Value:    nsecOf(100 * time.Millisecond),
	})
	if err != nil {
		t.Fatalf("second timerfd-settime: %v", err)
	}
	if old.Interval != (siglib.Timespec{}) || old.Value.Sec != 0 ||
		old.Value.Nsec <= 0 || old.Value.Nsec > int64(50*time.Millisecond) {
		t.Fatalf("second Settime old = %+v, want a pending one-shot within 50ms", old)
	}
	// The timerfd fires: a read in the server blocks until expiry and then
	// returns the 8-byte expiry count.
	if got := shExit(t, tfd.FD(), "timeout 5 dd bs=8 count=1 <&3 > /dev/null"); got != 0 {
		t.Fatalf("timerfd did not deliver an expiry within 5s: dd exited %d", got)
	}
	if err := tfd.Close(); err != nil {
		t.Fatalf("closing timerfd: %v", err)
	}

	// Control: a timer scheduled an hour out never fires, so the read is
	// killed by timeout (exit status 124).
	far, err := siglib.TimerfdCreate(thread, siglib.ClockMonotonic, 0)
	if err != nil {
		t.Fatalf("timerfd-create (far): %v", err)
	}
	if _, err := far.Settime(0, siglib.Itimerspec{Value: siglib.Timespec{Sec: 3600}}); err != nil {
		t.Fatalf("timerfd-settime (far): %v", err)
	}
	if got := shExit(t, far.FD(), "timeout 1 dd bs=8 count=1 <&3 > /dev/null"); got != 124 {
		t.Fatalf("far-future timer fired early: dd exited %d, want 124 (timeout)", got)
	}
	if err := far.Close(); err != nil {
		t.Fatalf("closing far timerfd: %v", err)
	}
	if _, err := siglib.TimerfdCreate(thread, siglib.Clock(9999), 0); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("timerfd-create clock 9999: got %v, want EINVAL", err)
	}
}

func TestMemfdCreate(t *testing.T) {
	requireBin(t, "sh")
	thread := rsyscall.UseThread(t)

	fd, err := siglib.MemfdCreate(thread, "siglib-test", 0)
	if err != nil {
		t.Fatalf("memfd-create: %v", err)
	}
	fdOpenInTask(t, fd)
	if err := fd.Close(); err != nil {
		t.Fatalf("closing memfd: %v", err)
	}
	ce, err := siglib.MemfdCreate(thread, "siglib-test-cloexec", siglib.MfdCloexec)
	if err != nil {
		t.Fatalf("memfd-create with MFD_CLOEXEC: %v", err)
	}
	fdOpenInTask(t, ce)
	if err := ce.Close(); err != nil {
		t.Fatalf("closing cloexec memfd: %v", err)
	}
	// Unknown flag bits reach the kernel and come back as EINVAL.
	if _, err := siglib.MemfdCreate(thread, "bad", 0x80000000); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("memfd-create flags=0x80000000: got %v, want EINVAL", err)
	}
	// A NUL inside the name would truncate it silently in the kernel.
	if _, err := siglib.MemfdCreate(thread, "a\x00b", 0); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("memfd-create with NUL in name: got %v, want EINVAL", err)
	}
}

func TestClockGettimeRemote(t *testing.T) {
	thread := rsyscall.UseThread(t)
	rt, err := siglib.ClockGettime(thread, siglib.ClockRealtime)
	if err != nil {
		t.Fatalf("clock-gettime CLOCK_REALTIME: %v", err)
	}
	if d := rt.Sec - time.Now().Unix(); d < -5 || d > 5 {
		t.Fatalf("CLOCK_REALTIME %d s off this process's time.Now", d)
	}
	mono1, err := siglib.ClockGettime(thread, siglib.ClockMonotonic)
	if err != nil {
		t.Fatalf("clock-gettime CLOCK_MONOTONIC: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	mono2, err := siglib.ClockGettime(thread, siglib.ClockMonotonic)
	if err != nil {
		t.Fatalf("second clock-gettime CLOCK_MONOTONIC: %v", err)
	}
	if elapsed := siglibElapsed(mono1, mono2); elapsed < 40*time.Millisecond {
		t.Fatalf("CLOCK_MONOTONIC advanced %v over a 50ms sleep", elapsed)
	}
	if _, err := siglib.ClockGettime(thread, siglib.Clock(0x7fffffff)); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("clock-gettime clock 0x7fffffff: got %v, want EINVAL", err)
	}
}

func TestClockGettimeLocal(t *testing.T) {
	rt, err := siglib.ClockGettime(rsyscall.LocalThread, siglib.ClockRealtime)
	if err != nil {
		t.Fatalf("local clock-gettime CLOCK_REALTIME: %v", err)
	}
	if d := rt.Sec - time.Now().Unix(); d < -5 || d > 5 {
		t.Fatalf("local CLOCK_REALTIME %d s off time.Now", d)
	}
	if _, err := siglib.ClockGettime(rsyscall.LocalThread, siglib.Clock(0x7fffffff)); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("local clock-gettime clock 0x7fffffff: got %v, want EINVAL", err)
	}
}

// nsecOf converts a duration to the Timespec a timerfd setting wants.
func nsecOf(d time.Duration) siglib.Timespec {
	return siglib.Timespec{Nsec: d.Nanoseconds()}
}

// siglibElapsed returns the CLOCK_MONOTONIC distance between two reads.
func siglibElapsed(from, to siglib.Timespec) time.Duration {
	return time.Duration(to.Sec-from.Sec)*time.Second + time.Duration(to.Nsec-from.Nsec)
}
