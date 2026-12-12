// Package nix ports rsyscall.org's nix.py: typed access to the Nix store,
// realisation of store paths on threads, and deployment of store paths
// between stores. The original's deployment pipe — `nix-store --export` on
// the source store streamed into `nix-store --import` on the target — is
// ported as a pipe between two threads.
//
// One thing the original has that the port cannot: build-time generated
// nixdeps (import_nix_dep resolves names against paths baked in by the Nix
// build). This module is built without Nix, so deps register explicitly
// with RegisterNixDep; ImportNixDep looks the name up there.
package nix

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path"
	"strings"
	"sync"
	"syscall"

	"integration/rsyscall"
	"integration/rsyscall/unistd"
)

// Op number (design.md "Op number registry", nix range 0x90-0x97):
//
//	0x90 nix-readlink — readlink(2) on a path in the thread
const opReadlink byte = 0x90

// oPath is O_PATH (open for path operations only, no read/write); the Go
// syscall package does not export it on linux/amd64.
const oPath = 0x200000

// NixPath is a path in the Nix store, deployable to a remote host with
// Nix. Constructing one validates the /nix/store prefix.
type NixPath struct {
	rsyscall.Path
}

// NewNixPath validates that p is a store path and returns it.
func NewNixPath(p rsyscall.Path) (*NixPath, error) {
	parts := strings.SplitN(string(path.Clean(string(p))), "/", 4)
	if len(parts) < 3 || parts[1] != "nix" || parts[2] != "store" {
		return nil, fmt.Errorf("nix: path doesn't start with /nix/store: %q", p)
	}
	return &NixPath{Path: rsyscall.Path(path.Clean(string(p)))}, nil
}

// Canonicalize resolves all symlinks in the path, in the thread's context,
// like the original's canonicalize: open O_PATH, readlink
// /proc/self/fd/N.
func Canonicalize(t *rsyscall.Thread, p rsyscall.Path) (rsyscall.Path, error) {
	f, err := unistd.Open(t, p, oPath, 0)
	if err != nil {
		return "", fmt.Errorf("nix: canonicalize %s: %w", p, err)
	}
	defer f.Close()
	procPath := rsyscall.Path(fmt.Sprintf("/proc/self/fd/%d", f.Near()))
	target, err := readlink(t, procPath)
	if err != nil {
		return "", fmt.Errorf("nix: canonicalize %s: %w", p, err)
	}
	return rsyscall.Path(target), nil
}

// MakeNixPath canonicalizes the path in the thread's context and returns
// it as a NixPath.
func MakeNixPath(t *rsyscall.Thread, p rsyscall.Path) (*NixPath, error) {
	canon, err := Canonicalize(t, p)
	if err != nil {
		return nil, err
	}
	return NewNixPath(canon)
}

// StorePath is some Nix derivation which can be realised and deployed:
// its canonical store path plus its closure.
type StorePath struct {
	Path    rsyscall.Path
	Closure []rsyscall.Path
}

// Store is a Nix store: it realises store paths onto the thread's
// filesystem view, remembering realised paths as roots.
type Store struct {
	Thread *rsyscall.Thread
	roots  map[string]rsyscall.Path
	mu     sync.Mutex
}

// NewStore returns a store on the thread's view, with the given nix store
// path (the nix package itself) as its first root.
func NewStore(t *rsyscall.Thread, nix *StorePath) *Store {
	s := &Store{Thread: t, roots: map[string]rsyscall.Path{}}
	s.AddRoot(nix, nix.Path)
	return s
}

// AddRoot remembers where a store path has been realised, like the
// original's temporary GC roots.
func (s *Store) AddRoot(sp *StorePath, p rsyscall.Path) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roots[string(sp.Path)] = p
}

// Realise turns a StorePath into a concrete path on this store: the root
// if known, the path itself if present on the thread, or deployed from the
// local store otherwise.
func (s *Store) Realise(sp *StorePath) (rsyscall.Path, error) {
	s.mu.Lock()
	if p, ok := s.roots[string(sp.Path)]; ok {
		s.mu.Unlock()
		return p, nil
	}
	s.mu.Unlock()
	if f, err := unistd.Open(s.Thread, sp.Path, syscall.O_RDONLY, 0); err == nil {
		f.Close()
		s.AddRoot(sp, sp.Path)
		return sp.Path, nil
	}
	if err := s.Deploy(sp); err != nil {
		return "", err
	}
	s.AddRoot(sp, sp.Path)
	return sp.Path, nil
}

// Bin realises the store path and returns a Command for the binary named
// name in its bin directory.
func (s *Store) Bin(sp *StorePath, name string) (rsyscall.Command, error) {
	p, err := s.Realise(sp)
	if err != nil {
		return rsyscall.Command{}, err
	}
	return rsyscall.Command{Path: p.Join("bin", name), Args: []string{name}}, nil
}

// Deploy copies the store path and its closure from the local store into
// this store: `nix-store --export` on the local thread piped into
// `nix-store --import` on the thread. Requires the nix-store binary on
// both sides.
func (s *Store) Deploy(sp *StorePath) error {
	if LocalStore == nil {
		return errors.New("nix: no local store: register Nix deps first (RegisterNixDep)")
	}
	pipe, err := unistd.Pipe2(rsyscall.LocalThread, syscall.O_CLOEXEC)
	if err != nil {
		return fmt.Errorf("nix: deploy pipe: %w", err)
	}
	defer pipe.Write.Close()
	defer pipe.Read.Close()

	// The remote side reads the stream from fd 3: shell redirection puts
	// it on stdin, since exec passes extra fds as 3, 4, 5, ....
	importCmd := (rsyscall.Command{
		Path: "nix-store",
		Args: []string{"--import", "<&3"},
		Fds:  []*rsyscall.FileDescriptor{pipe.Read.Handle()},
	}).InShellForm()
	var importErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		importErr = s.Thread.Run(importCmd)
	}()
	exportCmd := (rsyscall.Command{
		Path: "nix-store",
		Args: []string{"--export", string(sp.Path), ">&4"},
		Fds:  []*rsyscall.FileDescriptor{pipe.Write.Handle()},
	}).InShellForm()
	if err := rsyscall.LocalThread.Run(exportCmd); err != nil {
		wg.Wait()
		return fmt.Errorf("nix: deploy export %s: %w", sp.Path, err)
	}
	wg.Wait()
	if importErr != nil {
		return fmt.Errorf("nix: deploy import %s: %w", sp.Path, importErr)
	}
	return nil
}

// String renders the store path as its path.
func (sp *StorePath) String() string { return string(sp.Path) }

// nixDeps is the registered-dependency table standing in for the
// original's build-time generated nixdeps module.
var nixDeps = map[string]*StorePath{}

// RegisterNixDep registers a Nix dependency under its name, as the Nix
// build would bake in. Calling it twice with the same name keeps the
// first registration.
func RegisterNixDep(name string, sp *StorePath) {
	if _, ok := nixDeps[name]; !ok {
		nixDeps[name] = sp
	}
}

// ImportNixDep returns the registered Nix dependency with this name, the
// original's import_nix_dep.
func ImportNixDep(name string) (*StorePath, error) {
	sp, ok := nixDeps[name]
	if !ok {
		return nil, fmt.Errorf("nix: no registered dependency %q (call RegisterNixDep)", name)
	}
	return sp, nil
}

// ErrNoNix is returned by paths that need a real Nix store when none is
// available.
var ErrNoNix = errors.New("nix: nix is not available in this environment")

// LocalStore is the store on the local thread; nil until LocalStoreOf is
// called and nix is available.
var LocalStore *Store

// LocalStoreOf returns the local store rooted at the nix store path.
func LocalStoreOf(nix *StorePath) *Store {
	if LocalStore == nil {
		LocalStore = NewStore(rsyscall.LocalThread, nix)
	}
	return LocalStore
}

// handleReadlink serves op 0x90: readlink(2) on a path. Payload:
// [pathlen u32][path][buflen u32]; reply: the link target.
func handleReadlink(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) < 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	n := int(binary.LittleEndian.Uint32(payload[0:4]))
	bufLen := int(binary.LittleEndian.Uint32(payload[len(payload)-4:]))
	if n <= 0 || 4+n+4 != len(payload) || bufLen <= 0 || bufLen > 4096 {
		return nil, nil, int32(syscall.EINVAL)
	}
	p := string(payload[4 : 4+n])
	target := make([]byte, bufLen)
	m, err := syscall.Readlink(p, target)
	if err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return target[:m], nil, 0
}

// readlink reads a symlink's target through the thread.
func readlink(t *rsyscall.Thread, p rsyscall.Path) (string, error) {
	if t.IsLocal() {
		target := make([]byte, 4096)
		m, err := syscall.Readlink(string(p), target)
		if err != nil {
			return "", err
		}
		return string(target[:m]), nil
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(len(p)))
	payload = append(payload, string(p)...)
	payload = binary.LittleEndian.AppendUint32(payload, 4096)
	body, _, err := t.Call(opReadlink, payload, nil)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// init registers this package's op; the re-exec'd test binary runs every
// package init before serving, so servers always know them.
func init() {
	rsyscall.RegisterOp(opReadlink, "nix-readlink", handleReadlink)
}
