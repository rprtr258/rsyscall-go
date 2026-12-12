package nix

import (
	"os"
	"path/filepath"
	"testing"

	"integration/rsyscall"
)

func TestMain(m *testing.M) {
	// Test binaries double as servers in other packages' tests when re-exec'd
	// with a serve flag; without this the re-executed binary would rerun the
	// whole suite and fork-bomb.
	rsyscall.ServeIfServer()
	os.Exit(m.Run())
}

func TestNixPathValidation(t *testing.T) {
	if _, err := NewNixPath("/nix/store/abc123-hello"); err != nil {
		t.Fatalf("valid store path rejected: %v", err)
	}
	if _, err := NewNixPath("/usr/bin/ls"); err == nil {
		t.Fatal("non-store path accepted")
	}
	if _, err := NewNixPath("nix/store/abc123-hello"); err == nil {
		t.Fatal("relative path accepted")
	}
}

func TestCanonicalize(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(real, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	got, err := Canonicalize(rsyscall.LocalThread, rsyscall.Path(link))
	if err != nil {
		t.Fatal(err)
	}
	if got != rsyscall.Path(real) {
		t.Fatalf("Canonicalize = %q, wanted %q", got, real)
	}
}

func TestCanonicalizeRemote(t *testing.T) {
	thread := rsyscall.UseThread(t)
	defer thread.Exit()
	dir := t.TempDir()
	real := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(real, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	got, err := Canonicalize(thread, rsyscall.Path(link))
	if err != nil {
		t.Fatal(err)
	}
	if got != rsyscall.Path(real) {
		t.Fatalf("Canonicalize through a thread = %q, wanted %q", got, real)
	}
}

func TestImportNixDep(t *testing.T) {
	if _, err := ImportNixDep("bash"); err == nil {
		t.Fatal("unregistered dep imported without error")
	}
	dir := t.TempDir()
	bashPath := filepath.Join(dir, "bash-spelled-path")
	RegisterNixDep("bash", &StorePath{Path: rsyscall.Path(bashPath)})
	sp, err := ImportNixDep("bash")
	if err != nil {
		t.Fatal(err)
	}
	if sp.Path != rsyscall.Path(bashPath) {
		t.Fatalf("Path = %q", sp.Path)
	}
}

func TestRealiseRootsAndPresence(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "dep")
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	sp := &StorePath{Path: rsyscall.Path(p)}
	store := NewStore(rsyscall.LocalThread, sp)

	// A known root realises to its root path without touching the store.
	other := &StorePath{Path: rsyscall.Path(p)}
	got, err := store.Realise(other)
	if err != nil {
		t.Fatal(err)
	}
	if got != rsyscall.Path(p) {
		t.Fatalf("Realise = %q, wanted %q", got, p)
	}

	// A path present on the filesystem realises to itself.
	present := filepath.Join(dir, "present")
	if err := os.MkdirAll(present, 0o755); err != nil {
		t.Fatal(err)
	}
	sp2 := &StorePath{Path: rsyscall.Path(present)}
	got, err = store.Realise(sp2)
	if err != nil {
		t.Fatalf("Realise of a present path: %v", err)
	}
	if got != rsyscall.Path(present) {
		t.Fatalf("Realise = %q, wanted %q", got, present)
	}

	// A missing path needs the nix CLI, which is absent here: the
	// deploy fails cleanly instead of lying.
	missing := &StorePath{Path: rsyscall.Path(filepath.Join(dir, "missing-dep"))}
	if _, err := store.Realise(missing); err == nil {
		t.Fatal("Realise of a missing path = nil error, wanted a deploy failure")
	}
}
