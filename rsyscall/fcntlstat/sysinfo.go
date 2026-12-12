package fcntlstat

import (
	"encoding/binary"
	"fmt"
	"syscall"

	"integration/rsyscall"
)

// SysinfoResult is the information from sysinfo(2), read in the given
// thread's context (so its server process's memory state, not this one's).
type SysinfoResult struct {
	Uptime    int64 // seconds since boot
	Loads     [3]uint64
	Totalram  uint64 // in Unit-byte units
	Freeram   uint64
	Sharedram uint64
	Bufferram uint64
	Totalswap uint64
	Freeswap  uint64
	Procs     uint16 // current process count
	Totalhigh uint64
	Freehigh  uint64
	Unit      uint32 // ram unit size in bytes
}

// sysinfoWireSize is the wire size of SysinfoResult: uptime, six memory
// words, the process count, two more memory words, and the unit.
const sysinfoWireSize = 8 + 3*8 + 6*8 + 2 + 2*8 + 4

// Size returns the wire size of the result.
func (r SysinfoResult) Size() int { return sysinfoWireSize }

// Marshal serializes the result to the wire format, little-endian.
func (r SysinfoResult) Marshal() []byte {
	b := make([]byte, r.Size())
	binary.LittleEndian.PutUint64(b[0:8], uint64(r.Uptime))
	off := 8
	for _, load := range r.Loads {
		binary.LittleEndian.PutUint64(b[off:off+8], load)
		off += 8
	}
	off += memWordsPut(b[off:], r.Totalram, r.Freeram, r.Sharedram, r.Bufferram, r.Totalswap, r.Freeswap)
	binary.LittleEndian.PutUint16(b[off:off+2], r.Procs)
	off += 2
	off += memWordsPut(b[off:], r.Totalhigh, r.Freehigh)
	binary.LittleEndian.PutUint32(b[off:off+4], r.Unit)
	return b
}

// Unmarshal parses b as a serialized SysinfoResult, rejecting short input.
func (r *SysinfoResult) Unmarshal(b []byte) error {
	if len(b) < r.Size() {
		return fmt.Errorf("fcntlstat: SysinfoResult needs %d bytes, got %d", r.Size(), len(b))
	}
	r.Uptime = int64(binary.LittleEndian.Uint64(b[0:8]))
	off := 8
	for i := range r.Loads {
		r.Loads[i] = binary.LittleEndian.Uint64(b[off : off+8])
		off += 8
	}
	off += memWordsGet(b[off:], &r.Totalram, &r.Freeram, &r.Sharedram, &r.Bufferram, &r.Totalswap, &r.Freeswap)
	r.Procs = binary.LittleEndian.Uint16(b[off : off+2])
	off += 2
	off += memWordsGet(b[off:], &r.Totalhigh, &r.Freehigh)
	r.Unit = binary.LittleEndian.Uint32(b[off : off+4])
	return nil
}

// memWordsPut writes the u64 words into b, returning the bytes consumed.
func memWordsPut(b []byte, words ...uint64) int {
	for i, w := range words {
		binary.LittleEndian.PutUint64(b[i*8:i*8+8], w)
	}
	return len(words) * 8
}

// memWordsGet reads len(out) u64 words from b into the targets, returning
// the bytes consumed.
func memWordsGet(b []byte, words ...*uint64) int {
	for i, w := range words {
		*w = binary.LittleEndian.Uint64(b[i*8 : i*8+8])
	}
	return len(words) * 8
}

// Sysinfo returns system statistics in the thread's context.
func Sysinfo(t *rsyscall.Thread) (SysinfoResult, error) {
	if t == rsyscall.LocalThread {
		var si syscall.Sysinfo_t
		if err := syscall.Sysinfo(&si); err != nil {
			return SysinfoResult{}, err
		}
		return sysinfoOf(si), nil
	}
	body, _, err := t.Call(OpSysinfo, nil, nil)
	if err != nil {
		return SysinfoResult{}, err
	}
	var r SysinfoResult
	if err := r.Unmarshal(body); err != nil {
		return SysinfoResult{}, fmt.Errorf("fcntlstat: sysinfo reply: %w", err)
	}
	return r, nil
}

// sysinfoOf converts the syscall's sysinfo layout to SysinfoResult.
func sysinfoOf(si syscall.Sysinfo_t) SysinfoResult {
	return SysinfoResult{
		Uptime:    si.Uptime,
		Loads:     si.Loads,
		Totalram:  si.Totalram,
		Freeram:   si.Freeram,
		Sharedram: si.Sharedram,
		Bufferram: si.Bufferram,
		Totalswap: si.Totalswap,
		Freeswap:  si.Freeswap,
		Procs:     si.Procs,
		Totalhigh: si.Totalhigh,
		Freehigh:  si.Freehigh,
		Unit:      si.Unit,
	}
}

// handleSysinfo serves op 0x27: sysinfo(2) in the server process.
func handleSysinfo(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	closeStrayFds(fdArgs)
	if len(payload) != 0 {
		return nil, nil, int32(syscall.EINVAL)
	}
	var si syscall.Sysinfo_t
	if err := syscall.Sysinfo(&si); err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return sysinfoOf(si).Marshal(), nil, 0
}
