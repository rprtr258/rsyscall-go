package environ

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"

	"integration/rsyscall"
)

// Environment is the environment of a thread: a map of KEY=VALUE entries.
// The zero value is an empty environment. It is not safe for concurrent
// use; clone it for independent copies.
type Environment struct {
	vars map[string]string
}

// ParseEnvironment parses "KEY=VALUE" entries into an Environment, later
// entries winning over earlier ones on duplicate keys. An entry without
// '=' is an error; empty entries are skipped.
func ParseEnvironment(entries []string) (*Environment, error) {
	env := &Environment{vars: make(map[string]string, len(entries))}
	for _, entry := range entries {
		if entry == "" {
			continue
		}
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("environ: entry %q has no '='", entry)
		}
		env.vars[key] = value
	}
	return env, nil
}

// Get returns the value for key and whether it is present.
func (e *Environment) Get(key string) (string, bool) {
	value, ok := e.vars[key]
	return value, ok
}

// Set sets key to value, replacing any previous entry.
func (e *Environment) Set(key, value string) {
	if e.vars == nil {
		e.vars = make(map[string]string)
	}
	e.vars[key] = value
}

// Remove deletes key if present.
func (e *Environment) Remove(key string) {
	delete(e.vars, key)
}

// Clone returns an independent copy of the environment.
func (e *Environment) Clone() *Environment {
	return &Environment{vars: maps.Clone(e.vars)}
}

// Mkenv returns the environment as "KEY=VALUE" entries for Command.Env,
// sorted by key for a deterministic vector.
func (e *Environment) Mkenv() []string {
	entries := make([]string, 0, len(e.vars))
	for _, key := range slices.Sorted(maps.Keys(e.vars)) {
		entries = append(entries, key+"="+e.vars[key])
	}
	return entries
}

// environCache caches one environ snapshot per thread, so InheritFromThread
// asks a thread's server only once. Entries live as long as the Thread
// objects; a snapshot is not invalidated when the thread execs.
var environCache sync.Map // *rsyscall.Thread -> *Environment

// InheritFromThread returns the thread's environment: a snapshot of the
// environ the thread's program currently runs with. The local thread's
// environment is read directly; a remote thread's server is asked once over
// the wire (op 0x68 get-environ) and the parsed result is cached, so later
// calls return the same *Environment without another roundtrip.
func InheritFromThread(t *rsyscall.Thread) (*Environment, error) {
	if cached, ok := environCache.Load(t); ok {
		return cached.(*Environment), nil
	}
	var entries []string
	if t.IsLocal() {
		entries = os.Environ()
	} else {
		body, _, err := t.Call(opGetEnviron, nil, nil)
		if err != nil {
			return nil, fmt.Errorf("environ: reading thread environ: %w", err)
		}
		entries = splitNulStrings(body)
	}
	env, err := ParseEnvironment(entries)
	if err != nil {
		return nil, fmt.Errorf("environ: parsing thread environ: %w", err)
	}
	environCache.Store(t, env)
	return env, nil
}

// splitNulStrings splits a NUL-separated record into its entries, dropping
// empty ones.
func splitNulStrings(body []byte) []string {
	parts := bytes.Split(body, []byte{0})
	entries := make([]string, 0, len(parts))
	for _, part := range parts {
		if len(part) > 0 {
			entries = append(entries, string(part))
		}
	}
	return entries
}

// handleGetEnviron serves op 0x68: the server's own environ as
// NUL-separated KEY=VALUE entries. The reply body is u16-length-framed, so
// an environ beyond the frame limit fails instead of truncating.
func handleGetEnviron(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	var body []byte
	for _, entry := range os.Environ() {
		body = append(body, entry...)
		body = append(body, 0)
	}
	if len(body) > rsyscall.MaxBody {
		return []byte("environ exceeds reply size limit"), nil, 255
	}
	return body, nil, 0
}

// binary wrapper kept local: ops send small fixed-width integers only.
func u32le(v uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return b[:]
}

func init() {
	rsyscall.RegisterOp(opGetEnviron, "get-environ", handleGetEnviron)
}
