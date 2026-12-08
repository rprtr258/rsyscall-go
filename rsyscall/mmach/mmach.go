package mmach

import (
	"encoding/binary"
	"errors"
	"runtime"
	"sort"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"integration/rsyscall"
)

// nilThread guards against a nil thread argument; every syscall names the
// thread whose context it runs in.
var errNilThread = errors.New("rsyscall/mmach: nil thread")

// wireCall dispatches one op to a remote thread's server and returns the
// reply body. Errors arrive wrapped with the wire errno preserved.
func wireCall(t *rsyscall.Thread, op byte, payload []byte) ([]byte, error) {
	body, _, err := t.Call(op, payload, nil)
	return body, err
}

// Prot is the protection of a memory mapping, as mmap and mprotect take.
type Prot uint32

// Linux prot flags for mmap/mprotect.
const (
	PROT_NONE  Prot = 0x0
	PROT_READ  Prot = 0x1
	PROT_WRITE Prot = 0x2
	PROT_EXEC  Prot = 0x4
)

// MapFlags are the flags of an mmap.
type MapFlags uint32

// Linux mmap flags.
const (
	MAP_SHARED          MapFlags = 0x01
	MAP_PRIVATE         MapFlags = 0x02
	MAP_FIXED           MapFlags = 0x10
	MAP_ANONYMOUS       MapFlags = 0x20
	MAP_GROWSDOWN       MapFlags = 0x0100
	MAP_DENYWRITE       MapFlags = 0x0800
	MAP_EXECUTABLE      MapFlags = 0x1000
	MAP_LOCKED          MapFlags = 0x2000
	MAP_NORESERVE       MapFlags = 0x4000
	MAP_POPULATE        MapFlags = 0x8000
	MAP_NONBLOCK        MapFlags = 0x10000
	MAP_STACK           MapFlags = 0x20000
	MAP_HUGETLB         MapFlags = 0x40000
	MAP_SYNC            MapFlags = 0x80000
	MAP_FIXED_NOREPLACE MapFlags = 0x100000
)

// MemoryMapping is a mapping in a thread's address space, as mmap created
// it. The memory is valid until Munmap, the mapping's thread replaces its
// program (exec tears down the address space), or the thread's process
// exits. Local mappings also expose their bytes through Bytes; remote
// mappings are only reachable through their owning thread's ops.
type MemoryMapping struct {
	task   *rsyscall.Thread
	addr   uintptr
	length int
	prot   Prot
	flags  MapFlags
	offset int64
	data   []byte // the mapped bytes; set only for local mappings
}

// Addr returns the mapping's start address, valid in its thread.
func (m *MemoryMapping) Addr() uintptr { return m.addr }

// Length returns the mapping's size in bytes.
func (m *MemoryMapping) Length() int { return m.length }

// Prot returns the mapping's current protection.
func (m *MemoryMapping) Prot() Prot { return m.prot }

// Flags returns the flags the mapping was created with.
func (m *MemoryMapping) Flags() MapFlags { return m.flags }

// Offset returns the file offset the mapping was created at (0 for
// anonymous mappings).
func (m *MemoryMapping) Offset() int64 { return m.offset }

// Task returns the thread whose address space holds the mapping.
func (m *MemoryMapping) Task() *rsyscall.Thread { return m.task }

// Bytes returns the mapping's memory as a slice for local mappings, and
// nil for remote ones — a remote mapping's bytes live in the server
// process and can only be reached through that thread's ops.
func (m *MemoryMapping) Bytes() []byte { return m.data }

// Mmap maps length bytes at addr in the thread's address space; a nil addr
// lets the kernel choose, and MAP_FIXED pins the mapping to addr. fd is a
// descriptor of the same thread for file-backed mappings and nil for
// anonymous ones; its near number travels in the op payload because the
// syscall executes in the thread's context. The returned mapping tracks
// the mapping's address and attributes.
func Mmap(t *rsyscall.Thread, addr unsafe.Pointer, length int, prot Prot, flags MapFlags, fd *rsyscall.FileDescriptor, offset int64) (*MemoryMapping, error) {
	if t == nil {
		return nil, errNilThread
	}
	if length <= 0 || offset < 0 {
		return nil, syscall.EINVAL
	}
	near := -1
	if fd != nil {
		var err error
		near, err = fd.Near()
		if err != nil {
			return nil, err
		}
	}
	if t.IsLocal() {
		mapped, err := unix.MmapPtr(near, offset, addr, uintptr(length), int(prot), int(flags))
		if err != nil {
			return nil, err
		}
		m := &MemoryMapping{
			task:   t,
			addr:   uintptr(mapped),
			length: length,
			prot:   prot,
			flags:  flags,
			offset: offset,
		}
		if mapped != nil {
			m.data = unsafe.Slice((*byte)(mapped), length)
		}
		return m, nil
	}
	payload := binary.LittleEndian.AppendUint64(nil, uint64(uintptr(addr)))
	payload = binary.LittleEndian.AppendUint64(payload, uint64(length))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(prot))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(flags))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(near))
	payload = binary.LittleEndian.AppendUint64(payload, uint64(offset))
	body, err := wireCall(t, opMmap, payload)
	if err != nil {
		return nil, err
	}
	if len(body) < 8 {
		return nil, errors.New("rsyscall/mmach: mmap returned a malformed reply")
	}
	return &MemoryMapping{
		task:   t,
		addr:   uintptr(binary.LittleEndian.Uint64(body)),
		length: length,
		prot:   prot,
		flags:  flags,
		offset: offset,
	}, nil
}

// Munmap unmaps the mapping: the package-level Munmap with the mapping's
// address and length.
func (m *MemoryMapping) Munmap() error {
	return Munmap(m.task, m.addr, m.length)
}

// Mprotect changes the mapping's protection and keeps the mapping's
// tracked protection in sync with the kernel.
func (m *MemoryMapping) Mprotect(prot Prot) error {
	if err := Mprotect(m.task, m.addr, m.length, prot); err != nil {
		return err
	}
	m.prot = prot
	return nil
}

// Munmap unmaps the range [addr, addr+length) in the thread's context.
func Munmap(t *rsyscall.Thread, addr uintptr, length int) error {
	if t == nil {
		return errNilThread
	}
	if t.IsLocal() {
		_, _, errno := syscall.RawSyscall(syscall.SYS_MUNMAP, addr, uintptr(length), 0)
		return errnoErr(errno)
	}
	payload := binary.LittleEndian.AppendUint64(nil, uint64(addr))
	payload = binary.LittleEndian.AppendUint64(payload, uint64(length))
	_, err := wireCall(t, opMunmap, payload)
	return err
}

// Mprotect changes the protection of the range [addr, addr+length) in the
// thread's context.
func Mprotect(t *rsyscall.Thread, addr uintptr, length int, prot Prot) error {
	if t == nil {
		return errNilThread
	}
	if t.IsLocal() {
		_, _, errno := syscall.RawSyscall(syscall.SYS_MPROTECT, addr, uintptr(length), uintptr(prot))
		return errnoErr(errno)
	}
	payload := binary.LittleEndian.AppendUint64(nil, uint64(addr))
	payload = binary.LittleEndian.AppendUint64(payload, uint64(length))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(prot))
	_, err := wireCall(t, opMprotect, payload)
	return err
}

// MountFlags are the flags of mount(2).
type MountFlags uint64

// Linux mount(2) flags (MS_*).
const (
	MS_RDONLY      MountFlags = 1
	MS_NOSUID      MountFlags = 2
	MS_NODEV       MountFlags = 4
	MS_NOEXEC      MountFlags = 8
	MS_SYNCHRONOUS MountFlags = 16
	MS_REMOUNT     MountFlags = 32
	MS_MANDLOCK    MountFlags = 64
	MS_DIRSYNC     MountFlags = 128
	MS_NOATIME     MountFlags = 1024
	MS_NODIRATIME  MountFlags = 2048
	MS_BIND        MountFlags = 4096
	MS_MOVE        MountFlags = 8192
	MS_REC         MountFlags = 16384
	MS_SILENT      MountFlags = 32768
	MS_POSIXACL    MountFlags = 1 << 16
	MS_UNBINDABLE  MountFlags = 1 << 17
	MS_PRIVATE     MountFlags = 1 << 18
	MS_SLAVE       MountFlags = 1 << 19
	MS_SHARED      MountFlags = 1 << 20
	MS_RELATIME    MountFlags = 1 << 21
	MS_I_VERSION   MountFlags = 1 << 23
	MS_STRICTATIME MountFlags = 1 << 24
	MS_LAZYTIME    MountFlags = 1 << 25
)

// Mount mounts fstype at target in the thread's mount namespace, like
// mount(2). An empty source, fstype, or data is passed to the kernel as
// NULL, matching mount(2)'s conventions for bind mounts and remounts.
func Mount(t *rsyscall.Thread, source, target, fstype string, flags MountFlags, data string) error {
	if t == nil {
		return errNilThread
	}
	if t.IsLocal() {
		return mountLocal(source, target, fstype, flags, data)
	}
	payload := binary.LittleEndian.AppendUint64(nil, uint64(flags))
	payload = appendNulString(payload, source)
	payload = appendNulString(payload, target)
	payload = appendNulString(payload, fstype)
	payload = appendNulString(payload, data)
	_, err := wireCall(t, opMount, payload)
	return err
}

// cstrPtr returns the syscall argument for the C string s, or NULL for the
// empty string, along with the backing bytes for runtime.KeepAlive.
func cstrPtr(s string) (uintptr, []byte, error) {
	if s == "" {
		return 0, nil, nil
	}
	b, err := syscall.ByteSliceFromString(s)
	if err != nil {
		return 0, nil, err
	}
	return uintptr(unsafe.Pointer(&b[0])), b, nil
}

// mountLocal issues mount(2) directly, preserving NULL-ness of the empty
// strings the Go syscall.Mount wrapper cannot express.
func mountLocal(source, target, fstype string, flags MountFlags, data string) error {
	sp, skeep, err := cstrPtr(source)
	if err != nil {
		return err
	}
	tp, tkeep, err := cstrPtr(target)
	if err != nil {
		return err
	}
	fp, fkeep, err := cstrPtr(fstype)
	if err != nil {
		return err
	}
	dp, dkeep, err := cstrPtr(data)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(syscall.SYS_MOUNT, sp, tp, fp, dp, 0, 0)
	runtime.KeepAlive(skeep)
	runtime.KeepAlive(tkeep)
	runtime.KeepAlive(fkeep)
	runtime.KeepAlive(dkeep)
	return errnoErr(errno)
}

// UmountFlags are the flags of umount2(2).
type UmountFlags uint32

// Linux umount2(2) flags (MNT_*/UMOUNT_*).
const (
	MNT_FORCE       UmountFlags = 0x1
	MNT_DETACH      UmountFlags = 0x2
	MNT_EXPIRE      UmountFlags = 0x4
	UMOUNT_NOFOLLOW UmountFlags = 0x8
)

// Umount2 unmounts target in the thread's mount namespace.
func Umount2(t *rsyscall.Thread, target string, flags UmountFlags) error {
	if t == nil {
		return errNilThread
	}
	if t.IsLocal() {
		return syscall.Unmount(target, int(flags))
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(flags))
	payload = appendNulString(payload, target)
	_, err := wireCall(t, opUmount2, payload)
	return err
}

// Chroot makes path the root directory of the thread.
func Chroot(t *rsyscall.Thread, path string) error {
	if t == nil {
		return errNilThread
	}
	if t.IsLocal() {
		return syscall.Chroot(path)
	}
	_, err := wireCall(t, opChroot, appendNulString(nil, path))
	return err
}

// PivotRoot moves the root of the thread's mount namespace to newRoot and
// makes the old root reachable at putOld; both must be mount points and
// putOld must live under newRoot.
func PivotRoot(t *rsyscall.Thread, newRoot, putOld string) error {
	if t == nil {
		return errNilThread
	}
	if t.IsLocal() {
		return syscall.PivotRoot(newRoot, putOld)
	}
	payload := appendNulString(nil, newRoot)
	payload = appendNulString(payload, putOld)
	_, err := wireCall(t, opPivotRoot, payload)
	return err
}

// PrctlOption is the option selector of prctl(2).
type PrctlOption uint64

// Linux prctl(2) options whose arguments are plain values; options whose
// arguments are pointers (PR_GET_NAME, PR_GET_PDEATHSIG) are served by
// dedicated helpers, because a remote pointer must address the server's
// memory.
const (
	PR_SET_PDEATHSIG       PrctlOption = 1
	PR_GET_PDEATHSIG       PrctlOption = 2
	PR_GET_DUMPABLE        PrctlOption = 3
	PR_SET_DUMPABLE        PrctlOption = 4
	PR_GET_KEEPCAPS        PrctlOption = 7
	PR_SET_KEEPCAPS        PrctlOption = 8
	PR_SET_NAME            PrctlOption = 15
	PR_GET_NAME            PrctlOption = 16
	PR_GET_SECCOMP         PrctlOption = 21
	PR_SET_SECCOMP         PrctlOption = 22
	PR_CAPBSET_READ        PrctlOption = 30
	PR_CAPBSET_DROP        PrctlOption = 31
	PR_SET_CHILD_SUBREAPER PrctlOption = 36
	PR_GET_CHILD_SUBREAPER PrctlOption = 37
	PR_SET_NO_NEW_PRIVS    PrctlOption = 38
	PR_GET_NO_NEW_PRIVS    PrctlOption = 39
)

// Prctl runs prctl(option, arg2..arg5) in the thread's context and returns
// the syscall's value. It serves the value-argument options; the
// pointer-argument options PR_SET_NAME and PR_GET_NAME are rejected here —
// their buffers must live in the server, so they have dedicated helpers
// (PrctlSetName/PrctlGetName).
func Prctl(t *rsyscall.Thread, option PrctlOption, args ...uintptr) (uintptr, error) {
	if t == nil {
		return 0, errNilThread
	}
	if option == PR_SET_NAME || option == PR_GET_NAME {
		return 0, errors.New("rsyscall/mmach: use PrctlSetName/PrctlGetName for the comm options")
	}
	if len(args) > 4 {
		return 0, syscall.EINVAL
	}
	var a [4]uintptr
	copy(a[:], args)
	if t.IsLocal() {
		r1, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, uintptr(option), a[0], a[1], a[2], a[3], 0)
		return r1, errnoErr(errno)
	}
	payload := binary.LittleEndian.AppendUint64(nil, uint64(option))
	for _, arg := range a {
		payload = binary.LittleEndian.AppendUint64(payload, uint64(arg))
	}
	body, err := wireCall(t, opPrctl, payload)
	if err != nil {
		return 0, err
	}
	if len(body) < 8 {
		return 0, errors.New("rsyscall/mmach: prctl returned a malformed reply")
	}
	return uintptr(binary.LittleEndian.Uint64(body)), nil
}

// commNameLen is the size of the comm buffer prctl's PR_SET_NAME and
// PR_GET_NAME share: 16 bytes including the NUL, so at most 15 name bytes.
const commNameLen = 16

// PrctlSetName sets the calling thread's comm name in the thread's
// process; names longer than 15 bytes are rejected, and embedded NUL bytes
// are invalid because the kernel would silently truncate at the first one.
func PrctlSetName(t *rsyscall.Thread, name string) error {
	if t == nil {
		return errNilThread
	}
	if len(name) >= commNameLen {
		return syscall.EINVAL
	}
	for i := 0; i < len(name); i++ {
		if name[i] == 0 {
			return syscall.EINVAL
		}
	}
	if t.IsLocal() {
		var buf [commNameLen]byte
		copy(buf[:], name)
		_, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, uintptr(PR_SET_NAME), uintptr(unsafe.Pointer(&buf[0])), 0, 0, 0, 0)
		runtime.KeepAlive(buf)
		return errnoErr(errno)
	}
	payload := binary.LittleEndian.AppendUint64(nil, uint64(PR_SET_NAME))
	payload = appendNulString(payload, name)
	_, err := wireCall(t, opPrctl, payload)
	return err
}

// PrctlGetName returns the comm name of the calling thread of the thread's
// process. The comm is a property of one OS thread, so on the multithreaded
// server this reads the serving thread's name.
func PrctlGetName(t *rsyscall.Thread) (string, error) {
	if t == nil {
		return "", errNilThread
	}
	if t.IsLocal() {
		var buf [commNameLen]byte
		_, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, uintptr(PR_GET_NAME), uintptr(unsafe.Pointer(&buf[0])), 0, 0, 0, 0)
		runtime.KeepAlive(buf)
		if errno != 0 {
			return "", errnoErr(errno)
		}
		return commString(buf[:]), nil
	}
	payload := binary.LittleEndian.AppendUint64(nil, uint64(PR_GET_NAME))
	body, err := wireCall(t, opPrctl, payload)
	if err != nil {
		return "", err
	}
	if len(body) != commNameLen {
		return "", errors.New("rsyscall/mmach: prctl get-name returned a malformed reply")
	}
	return commString(body), nil
}

// commString trims a comm buffer at its NUL padding.
func commString(buf []byte) string {
	for i, b := range buf {
		if b == 0 {
			return string(buf[:i])
		}
	}
	return string(buf[:])
}

// Resource is a resource selector for prlimit(2).
type Resource uint32

// Linux resource limits (RLIMIT_*).
const (
	RLIMIT_CPU        Resource = 0
	RLIMIT_FSIZE      Resource = 1
	RLIMIT_DATA       Resource = 2
	RLIMIT_STACK      Resource = 3
	RLIMIT_CORE       Resource = 4
	RLIMIT_RSS        Resource = 5
	RLIMIT_NPROC      Resource = 6
	RLIMIT_NOFILE     Resource = 7
	RLIMIT_MEMLOCK    Resource = 8
	RLIMIT_AS         Resource = 9
	RLIMIT_LOCKS      Resource = 10
	RLIMIT_SIGPENDING Resource = 11
	RLIMIT_MSGQUEUE   Resource = 12
	RLIMIT_NICE       Resource = 13
	RLIMIT_RTPRIO     Resource = 14
	RLIMIT_RTTIME     Resource = 15
	RLIM_INFINITY     uint64   = ^uint64(0)
)

// Rlimit is one resource's soft and hard limits, as prlimit(2) takes them.
type Rlimit struct {
	Cur uint64
	Max uint64
}

// Prlimit gets and sets one resource limit of the thread's process, like
// prlimit(2) with pid 0: a non-nil new sets the limit, a non-nil old
// receives the previous limit. Raising the soft limit above the hard limit
// requires privileges.
func Prlimit(t *rsyscall.Thread, resource Resource, new, old *Rlimit) error {
	if t == nil {
		return errNilThread
	}
	if t.IsLocal() {
		return prlimitLocal(int(resource), new, old)
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(resource))
	if new != nil {
		payload = binary.LittleEndian.AppendUint32(payload, 1)
		payload = binary.LittleEndian.AppendUint64(payload, new.Cur)
		payload = binary.LittleEndian.AppendUint64(payload, new.Max)
	} else {
		payload = binary.LittleEndian.AppendUint32(payload, 0)
		payload = binary.LittleEndian.AppendUint64(payload, 0)
		payload = binary.LittleEndian.AppendUint64(payload, 0)
	}
	body, err := wireCall(t, opPrlimit, payload)
	if err != nil {
		return err
	}
	if len(body) < 16 {
		return errors.New("rsyscall/mmach: prlimit returned a malformed reply")
	}
	if old != nil {
		old.Cur = binary.LittleEndian.Uint64(body)
		old.Max = binary.LittleEndian.Uint64(body[8:])
	}
	return nil
}

// prlimitLocal issues prlimit64 for this process, always fetching the old
// limit since the syscall needs a buffer for it either way.
func prlimitLocal(resource int, new, old *Rlimit) error {
	var newRL, oldRL syscall.Rlimit
	// NULL newp for a plain get: pointing it at the zeroed oldRL would set
	// the limit to (0,0), which is irreversible for an unprivileged caller.
	newp := uintptr(0)
	if new != nil {
		newRL = syscall.Rlimit{Cur: new.Cur, Max: new.Max}
		newp = uintptr(unsafe.Pointer(&newRL))
	}
	_, _, errno := syscall.RawSyscall6(syscall.SYS_PRLIMIT64, 0, uintptr(resource), newp, uintptr(unsafe.Pointer(&oldRL)), 0, 0)
	if errno != 0 {
		return errnoErr(errno)
	}
	if old != nil {
		old.Cur, old.Max = oldRL.Cur, oldRL.Max
	}
	return nil
}

// CPUSet is a set of CPU ids, as sched_setaffinity takes.
type CPUSet []int

// cpuSetBits is the bitmask size the wire ops use: 1024 CPUs, the kernel's
// default cpu_set_t width.
const cpuSetBits = 1024

// SchedSetAffinity pins the server's calling thread to cpus, like
// sched_setaffinity(2) with pid 0. An empty set is rejected by the kernel.
func SchedSetAffinity(t *rsyscall.Thread, cpus CPUSet) error {
	if t == nil {
		return errNilThread
	}
	mask, err := cpus.marshal()
	if err != nil {
		return err
	}
	if t.IsLocal() {
		_, _, errno := syscall.RawSyscall(syscall.SYS_SCHED_SETAFFINITY, 0, uintptr(len(mask)), uintptr(unsafe.Pointer(&mask[0])))
		runtime.KeepAlive(mask)
		return errnoErr(errno)
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(len(mask)))
	payload = append(payload, mask...)
	_, err = wireCall(t, opSchedSetAffinity, payload)
	return err
}

// SchedGetAffinity returns the CPUs the server's calling thread may run on.
func SchedGetAffinity(t *rsyscall.Thread) (CPUSet, error) {
	if t == nil {
		return nil, errNilThread
	}
	var body []byte
	if t.IsLocal() {
		mask := make([]byte, cpuSetBits/8)
		n, _, errno := syscall.RawSyscall(syscall.SYS_SCHED_GETAFFINITY, 0, uintptr(len(mask)), uintptr(unsafe.Pointer(&mask[0])))
		if errno != 0 {
			return nil, errnoErr(errno)
		}
		if int(n) > len(mask) {
			return nil, syscall.EINVAL
		}
		body = mask[:n]
	} else {
		var err error
		if body, err = wireCall(t, opSchedGetAffinity, nil); err != nil {
			return nil, err
		}
		if len(body) < 4 {
			return nil, errors.New("rsyscall/mmach: sched-getaffinity returned a malformed reply")
		}
		n := int(binary.LittleEndian.Uint32(body))
		if n < 0 || len(body)-4 < n {
			return nil, errors.New("rsyscall/mmach: sched-getaffinity returned a malformed reply")
		}
		body = body[4 : 4+n]
	}
	return unmarshalCPUSet(body)
}

// marshal renders the set as the kernel's little-endian bitmask.
func (cpus CPUSet) marshal() ([]byte, error) {
	mask := make([]byte, cpuSetBits/8)
	for _, cpu := range cpus {
		if cpu < 0 || cpu >= cpuSetBits {
			return nil, syscall.EINVAL
		}
		mask[cpu/8] |= 1 << (cpu % 8)
	}
	return mask, nil
}

// unmarshalCPUSet parses a little-endian bitmask into the sorted CPU ids it
// contains.
func unmarshalCPUSet(body []byte) (CPUSet, error) {
	if len(body) == 0 || len(body)%8 != 0 {
		return nil, errors.New("rsyscall/mmach: sched-getaffinity returned a malformed reply")
	}
	var cpus CPUSet
	for byteIdx, b := range body {
		for bit := 0; b > 0; bit++ {
			if b&1 != 0 {
				cpus = append(cpus, byteIdx*8+bit)
			}
			b >>= 1
		}
	}
	sort.Ints(cpus)
	return cpus, nil
}

// SchedYield yields the server's calling thread's CPU.
func SchedYield(t *rsyscall.Thread) error {
	if t == nil {
		return errNilThread
	}
	if t.IsLocal() {
		_, _, errno := syscall.RawSyscall(syscall.SYS_SCHED_YIELD, 0, 0, 0)
		return errnoErr(errno)
	}
	_, err := wireCall(t, opSchedYield, nil)
	return err
}

// Nice adjusts the thread's nice value by inc and returns the new value.
// It is issued as setpriority(2) over getpriority(2) — how libc implements
// nice(2), since the raw nice syscall number differs by architecture —
// clamped to the kernel's [-20, 19] range like nice(2) does. Unprivileged
// threads may only raise their nice value (lower their priority).
func Nice(t *rsyscall.Thread, inc int) (int, error) {
	if t == nil {
		return 0, errNilThread
	}
	if t.IsLocal() {
		if err := setNiceLocal(inc); err != nil {
			return 0, err
		}
		return getNiceLocal()
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(int32(inc)))
	body, err := wireCall(t, opNice, payload)
	if err != nil {
		return 0, err
	}
	if len(body) < 8 {
		return 0, errors.New("rsyscall/mmach: nice returned a malformed reply")
	}
	return int(int64(binary.LittleEndian.Uint64(body))), nil
}

// minNice and maxNice bound the kernel's nice range.
const (
	minNice = -20
	maxNice = 19
)

// setNiceLocal sets this thread's nice value to n, clamped to the kernel
// range.
func setNiceLocal(n int) error {
	if n < minNice {
		n = minNice
	}
	if n > maxNice {
		n = maxNice
	}
	_, _, errno := syscall.RawSyscall(syscall.SYS_SETPRIORITY, 0 /* PRIO_PROCESS */, 0, uintptr(int64(n)))
	return errnoErr(errno)
}

// getNiceLocal returns the current nice value of this thread; getpriority's
// raw return is 20 minus the nice value.
func getNiceLocal() (int, error) {
	prio, _, errno := syscall.RawSyscall(syscall.SYS_GETPRIORITY, 0, 0, 0)
	if errno != 0 {
		return 0, errnoErr(errno)
	}
	return 20 - int(prio), nil
}

// errnoErr normalizes a zero errno to a nil error.
func errnoErr(errno syscall.Errno) error {
	if errno == 0 {
		return nil
	}
	return errno
}

// appendNulString appends s with its NUL terminator; the empty string
// decodes to a NULL pointer on the receiving side.
func appendNulString(b []byte, s string) []byte {
	return append(append(b, s...), 0)
}
