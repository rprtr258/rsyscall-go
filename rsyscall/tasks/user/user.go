package user

import (
	"encoding/binary"
	"errors"
	"os"
	"strconv"
	"strings"

	"integration/rsyscall"
)

// MapLine is one id mapping line of a user namespace: Count ids starting
// at Inside inside the namespace map to Count ids starting at Outside in
// the parent namespace.
type MapLine struct {
	Inside  uint32
	Outside uint32
	Count   uint32
}

// Info is what a thread's server reports about its own identity: the
// process's uid/gid as it sees them, and the id mappings of its user
// namespace (empty when the process has not unshared).
type Identity struct {
	UID    int
	GID    int
	UIDMap []MapLine
	GIDMap []MapLine
}

// UnshareUser moves t's server process into a new user namespace with a
// single 0 → real-uid and 0 → real-gid mapping, then re-execs the server
// inside the namespace on its existing connection: the thread comes back
// running as uid 0, with a fresh process image. The caller's process is
// never affected.
//
// The thread stays usable afterwards — further ops run on the re-exec'd
// server — except for two effects of the replacement, inherent to the
// server handoff: Pointers allocated before the call are stale (the arena
// lived in the replaced server), and the thread's monitor connection dies
// with it, so children spawned after the unshare cannot be waited through
// this thread. The call is one-shot per namespace level: a second call
// nests a namespace and fails cleanly at the map write, since the outside
// id is no longer mapped in the parent namespace.
//
// The local thread has no server to unshare and re-exec, so calling this
// on it is an error. Unprivileged userns availability gates the call: it
// fails with syscall.Errno (EPERM, ENOSPC, …) where namespaces are
// unavailable.
func UnshareUser(t *rsyscall.Thread) error {
	if t.IsLocal() {
		return errors.New("rsyscall/tasks/user: cannot unshare-user the local thread: it has no server process to unshare and re-exec")
	}
	_, _, err := t.Call(OpUnshareUser, nil, nil)
	return err
}

// Info returns the server process's uid/gid as it sees them and the id
// mappings of its user namespace. On the local thread it reads this
// process's own /proc files directly; on a remote thread the server's
// userns-info op reports the server's view.
func Info(t *rsyscall.Thread) (Identity, error) {
	if t.IsLocal() {
		return localIdentity()
	}
	body, _, err := t.Call(OpUsernsInfo, nil, nil)
	if err != nil {
		return Identity{}, err
	}
	return parseInfo(body)
}

func localIdentity() (Identity, error) {
	uidMap, err := readMapFile("/proc/self/uid_map")
	if err != nil {
		return Identity{}, err
	}
	gidMap, err := readMapFile("/proc/self/gid_map")
	if err != nil {
		return Identity{}, err
	}
	return Identity{
		UID:    os.Getuid(),
		GID:    os.Getgid(),
		UIDMap: uidMap,
		GIDMap: gidMap,
	}, nil
}

// readMapFile reads and parses one /proc/.../[ug]id_map: whitespace-
// separated inside/outside/count triples, as the kernel renders them.
func readMapFile(path string) ([]MapLine, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(data))
	if len(fields)%3 != 0 {
		return nil, errors.New("rsyscall/tasks/user: malformed id map in " + path)
	}
	lines := make([]MapLine, 0, len(fields)/3)
	for i := 0; i < len(fields); i += 3 {
		m, err := parseMapLine(fields[i : i+3])
		if err != nil {
			return nil, err
		}
		lines = append(lines, m)
	}
	return lines, nil
}

func parseMapLine(fields []string) (MapLine, error) {
	var m MapLine
	vals := [3]uint32{}
	for i, f := range fields {
		v, err := strconv.ParseUint(f, 10, 32)
		if err != nil {
			return m, errors.New("rsyscall/tasks/user: malformed id map field " + strconv.Quote(f))
		}
		vals[i] = uint32(v)
	}
	return MapLine{Inside: vals[0], Outside: vals[1], Count: vals[2]}, nil
}

// usernsInfoBody is the userns-info reply wire shape: uid u32, gid u32,
// then each map as a u16 line count followed by inside/outside/count u32
// triples.
func parseInfo(body []byte) (Identity, error) {
	if len(body) < 8 {
		return Identity{}, errors.New("rsyscall/tasks/user: userns-info returned a malformed reply")
	}
	info := Identity{
		UID: int(binary.LittleEndian.Uint32(body[0:4])),
		GID: int(binary.LittleEndian.Uint32(body[4:8])),
	}
	rest := body[8:]
	info.UIDMap, rest = parseMapWire(rest)
	info.GIDMap, rest = parseMapWire(rest)
	if rest == nil {
		return Identity{}, errors.New("rsyscall/tasks/user: userns-info returned a malformed reply")
	}
	return info, nil
}

func parseMapWire(body []byte) ([]MapLine, []byte) {
	if len(body) < 2 {
		return nil, nil
	}
	n := int(binary.LittleEndian.Uint16(body[0:2]))
	body = body[2:]
	if n > maxMapLines || len(body) < n*12 {
		return nil, nil
	}
	lines := make([]MapLine, n)
	for i := range lines {
		lines[i] = MapLine{
			Inside:  binary.LittleEndian.Uint32(body[i*12 : i*12+4]),
			Outside: binary.LittleEndian.Uint32(body[i*12+4 : i*12+8]),
			Count:   binary.LittleEndian.Uint32(body[i*12+8 : i*12+12]),
		}
	}
	return lines, body[n*12:]
}

// maxMapLines bounds the parsed map-line count a malformed peer can make
// us allocate for: real maps hold a handful of lines.
const maxMapLines = 340 // u16 count × 12-byte lines within maxBody

func appendMapWire(body []byte, lines []MapLine) []byte {
	body = binary.LittleEndian.AppendUint16(body, uint16(len(lines)))
	for _, l := range lines {
		body = binary.LittleEndian.AppendUint32(body, l.Inside)
		body = binary.LittleEndian.AppendUint32(body, l.Outside)
		body = binary.LittleEndian.AppendUint32(body, l.Count)
	}
	return body
}
