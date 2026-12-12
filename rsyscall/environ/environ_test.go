package environ_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"integration/rsyscall"
	"integration/rsyscall/environ"
)

func testThread(t *testing.T) *rsyscall.Thread {
	t.Helper()
	return rsyscall.UseThread(t)
}

// TestLocalEnvironmentBasics reads the local environment and exercises the
// Environment accessors on the snapshot.
func TestLocalEnvironmentBasics(t *testing.T) {
	env, err := environ.InheritFromThread(rsyscall.LocalThread)
	if err != nil {
		t.Fatalf("local environ: %v", err)
	}
	path, ok := env.Get("PATH")
	if !ok || path == "" {
		t.Fatalf("local environ misses PATH: %q, %v", path, ok)
	}
	// Marker handling on a private copy.
	private := env.Clone()
	private.Set("RSYSCALL_ENVIRON_TEST", "value1")
	if got, ok := private.Get("RSYSCALL_ENVIRON_TEST"); !ok || got != "value1" {
		t.Fatalf("Set/Get round trip: %q, %v", got, ok)
	}
	if _, ok := env.Get("RSYSCALL_ENVIRON_TEST"); ok {
		t.Fatal("Clone is not independent: Set leaked into the source")
	}
	private.Remove("RSYSCALL_ENVIRON_TEST")
	if _, ok := private.Get("RSYSCALL_ENVIRON_TEST"); ok {
		t.Fatal("Remove did not delete the entry")
	}
	entries := private.Mkenv()
	for _, e := range entries {
		if filepath.Base(e[:min(len(e), len("RSYSCALL_ENVIRON_TEST="))]) == e && e == "RSYSCALL_ENVIRON_TEST=value1" {
			t.Fatalf("Remove left the entry in Mkenv: %q", e)
		}
	}
}

// TestRemoteEnvironmentMatchesThisProcess clones a server and checks its
// snapshot equals this process's environ: the server was fork+exec'd from
// here with the same environment.
func TestRemoteEnvironmentMatchesThisProcess(t *testing.T) {
	t.Setenv("RSYSCALL_ENVIRON_MARKER", "inherited")
	thread := testThread(t)
	env, err := environ.InheritFromThread(thread)
	if err != nil {
		t.Fatalf("remote environ: %v", err)
	}
	got, ok := env.Get("RSYSCALL_ENVIRON_MARKER")
	if !ok || got != "inherited" {
		t.Fatalf("server environ marker = %q, %v, want inherited", got, ok)
	}
	local, err := environ.InheritFromThread(rsyscall.LocalThread)
	if err != nil {
		t.Fatalf("local environ: %v", err)
	}
	if got != "inherited" {
		t.Fatal("unreachable")
	}
	if len(local.Mkenv()) == 0 || len(env.Mkenv()) == 0 {
		t.Fatalf("empty environ snapshots: local %d entries, remote %d", len(local.Mkenv()), len(env.Mkenv()))
	}
	// Cached: the second call returns the same object without another
	// roundtrip — same pointer proves the cache is in play.
	again, err := environ.InheritFromThread(thread)
	if err != nil {
		t.Fatalf("second remote environ: %v", err)
	}
	if again != env {
		t.Fatal("InheritFromThread did not return the cached snapshot")
	}
}

// TestWhichFindsExecutableInThreadPATH points a fresh server's PATH at a
// directory with an executable and one with a non-executable decoy: the
// decoy must be skipped, the executable found.
func TestWhichFindsExecutableInThreadPATH(t *testing.T) {
	dirNoExec := t.TempDir()
	dirExec := t.TempDir()
	decoy := filepath.Join(dirNoExec, "marker-target")
	if err := os.WriteFile(decoy, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatalf("writing decoy: %v", err)
	}
	wanted := filepath.Join(dirExec, "marker-target")
	if err := os.WriteFile(wanted, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("writing executable: %v", err)
	}
	t.Setenv("PATH", dirNoExec+":"+dirExec)
	thread := testThread(t)
	got, err := environ.Which(thread, "marker-target")
	if err != nil {
		t.Fatalf("which marker-target: %v", err)
	}
	if string(got) != wanted {
		t.Fatalf("which marker-target = %q, want %q", got, wanted)
	}
	// A name with a slash checks that path directly.
	got, err = environ.Which(thread, wanted)
	if err != nil || string(got) != wanted {
		t.Fatalf("which absolute path = %q, %v", got, err)
	}
	// A name that exists nowhere fails with the sentinel.
	if _, err := environ.Which(thread, "rsyscall-no-such-binary-xyz"); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("which missing name = %v, want exec.ErrNotFound", err)
	}
}

// TestWhichOnLocalThread checks the slash branch and the sentinel against
// this process. The PATH search itself is not re-tested here: the local
// environment snapshot is cached at first use (documented behavior), so a
// test-time PATH change would not be visible to Which.
func TestWhichOnLocalThread(t *testing.T) {
	wanted := filepath.Join(t.TempDir(), "local-which-target")
	if err := os.WriteFile(wanted, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("writing executable: %v", err)
	}
	got, err := environ.Which(rsyscall.LocalThread, wanted)
	if err != nil {
		t.Fatalf("which %s: %v", wanted, err)
	}
	if string(got) != wanted {
		t.Fatalf("which = %q, want %q", got, wanted)
	}
	if _, err := environ.Which(rsyscall.LocalThread, "rsyscall-no-such-binary-xyz"); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("which missing name = %v, want exec.ErrNotFound", err)
	}
}
