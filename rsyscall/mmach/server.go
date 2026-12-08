package mmach

import (
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"integration/rsyscall"
)

// The op numbers of this package, per design.md's mmach range 0x50–0x5F.
// 0x5D ns-ident extends the brief's syscall ops with the discovery op the
// namespace tags need.
const (
	opMmap              byte = 0x50
	opMunmap            byte = 0x51
	opMprotect          byte = 0x52
	opMount             byte = 0x53
	opUmount2           byte = 0x54
	opChroot            byte = 0x55
	opPivotRoot         byte = 0x56
	opPrctl             byte = 0x57
	opPrlimit           byte = 0x58
	opSchedSetAffinity  byte = 0x59
	opSchedGetAffinity  byte = 0x5A
	opSchedYield        byte = 0x5B
	opNice              byte = 0x5C
	opNamespaceIdentify byte = 0x5D
	opProcVMRead        byte = 0x5E
	opProcVMWrite       byte = 0x5F
)

// init registers this package's ops; the re-exec'd test binary runs every
// package init before serving, so servers always know them.
func init() {
	rsyscall.RegisterOp(opMmap, "mmap", handleMmap)
	rsyscall.RegisterOp(opMunmap, "munmap", handleMunmap)
	rsyscall.RegisterOp(opMprotect, "mprotect", handleMprotect)
	rsyscall.RegisterOp(opMount, "mount", handleMount)
	rsyscall.RegisterOp(opUmount2, "umount2", handleUmount2)
	rsyscall.RegisterOp(opChroot, "chroot", handleChroot)
	rsyscall.RegisterOp(opPivotRoot, "pivot_root", handlePivotRoot)
	rsyscall.RegisterOp(opPrctl, "prctl", handlePrctl)
	rsyscall.RegisterOp(opPrlimit, "prlimit", handlePrlimit)
	rsyscall.RegisterOp(opSchedSetAffinity, "sched_setaffinity", handleSchedSetAffinity)
	rsyscall.RegisterOp(opSchedGetAffinity, "sched_getaffinity", handleSchedGetAffinity)
	rsyscall.RegisterOp(opSchedYield, "sched_yield", handleSchedYield)
	rsyscall.RegisterOp(opNice, "nice", handleNice)
	rsyscall.RegisterOp(opNamespaceIdentify, "ns-ident", handleNamespaceIdentify)
	rsyscall.RegisterOp(opProcVMRead, "procvm-read", handleProcVMRead)
	rsyscall.RegisterOp(opProcVMWrite, "procvm-write", handleProcVMWrite)
}

// rejectFds closes fds transmitted with ops that take none, so a buggy
// caller cannot leak descriptors into the server's fd table.
func rejectFds(fdArgs []int) int32 {
	for _, fd := range fdArgs {
		syscall.Close(fd)
	}
	return int32(syscall.EINVAL)
}

// mmap maps in the server's address space for the mmap handler. Hint
// addresses (MAP_FIXED callers) are rejected: this port's mmap users pass
// nil hints. A negative fd is the anonymous-map convention.
func mmap(addr uintptr, length uint64, prot, flags uint32, fd int32, offset uint64) ([]byte, error) {
	if addr != 0 {
		return nil, syscall.EOPNOTSUPP
	}
	// syscall.Mmap does the page-shifted offset itself and returns a
	// properly typed slice, keeping the pointer conversion stdlib-owned.
	return syscall.Mmap(int(int64(fd)), int64(offset), int(length), int(prot), int(flags))
}

// handleMmap maps memory in the server's address space. The payload is
// [addr u64][length u64][prot u32][flags u32][fd i32][offset u64]; the
// reply body carries the mapped address.
func handleMmap(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) != 36 {
		return nil, nil, rejectFds(fdArgs)
	}
	addr := binary.LittleEndian.Uint64(payload[0:8])
	length := binary.LittleEndian.Uint64(payload[8:16])
	prot := binary.LittleEndian.Uint32(payload[16:20])
	flags := binary.LittleEndian.Uint32(payload[20:24])
	fd := int32(binary.LittleEndian.Uint32(payload[24:28]))
	offset := binary.LittleEndian.Uint64(payload[28:36])
	if length == 0 || int64(length) < 0 {
		return nil, nil, int32(syscall.EINVAL)
	}
	mapped, err := mmap(uintptr(addr), length, prot, flags, fd, offset)
	if err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	// Anonymous private maps are arena chunks: register them so the
	// mem-read/mem-write ops reach them. File-backed maps stay out —
	// their lifetime isn't ours to track.
	if fd == -1 {
		s.AddArenaChunk(uintptr(unsafe.Pointer(&mapped[0])), mapped)
	}
	return binary.LittleEndian.AppendUint64(nil, uint64(uintptr(unsafe.Pointer(&mapped[0])))), nil, 0
}

// handleMunmap unmaps a range of the server's address space.
func handleMunmap(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) != 16 {
		return nil, nil, rejectFds(fdArgs)
	}
	addr := uintptr(binary.LittleEndian.Uint64(payload[0:8]))
	length := uintptr(binary.LittleEndian.Uint64(payload[8:16]))
	_, _, errno := syscall.RawSyscall(syscall.SYS_MUNMAP, addr, length, 0)
	if errno == 0 {
		s.DropArenaChunk(addr, length)
	}
	return nil, nil, int32(errno)
}

// handleMprotect changes a range's protection.
func handleMprotect(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) != 20 {
		return nil, nil, rejectFds(fdArgs)
	}
	addr := uintptr(binary.LittleEndian.Uint64(payload[0:8]))
	length := uintptr(binary.LittleEndian.Uint64(payload[8:16]))
	prot := uintptr(binary.LittleEndian.Uint32(payload[16:20]))
	_, _, errno := syscall.RawSyscall(syscall.SYS_MPROTECT, addr, length, prot)
	return nil, nil, int32(errno)
}

// parseNulFields splits the payload into exactly n NUL-terminated fields,
// rejecting both a missing NUL and trailing bytes.
func parseNulFields(payload []byte, n int) ([]string, error) {
	fields := make([]string, 0, n)
	rest := payload
	for i := 0; i < n; i++ {
		end := -1
		for j, b := range rest {
			if b == 0 {
				end = j
				break
			}
		}
		if end < 0 {
			return nil, errors.New("rsyscall/mmach: string field without NUL terminator")
		}
		fields = append(fields, string(rest[:end]))
		rest = rest[end+1:]
	}
	if len(rest) != 0 {
		return nil, errors.New("rsyscall/mmach: trailing bytes after string fields")
	}
	return fields, nil
}

// handleMount mounts a filesystem in the server's mount namespace. The
// payload is [flags u64] followed by source, target, fstype, and data as
// NUL-terminated strings; the empty string arrives where the kernel takes
// NULL.
func handleMount(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) < 9 {
		return nil, nil, rejectFds(fdArgs)
	}
	flags := MountFlags(binary.LittleEndian.Uint64(payload[0:8]))
	fields, err := parseNulFields(payload[8:], 4)
	if err != nil {
		return nil, nil, int32(syscall.EINVAL)
	}
	err = mountLocal(fields[0], fields[1], fields[2], flags, fields[3])
	if err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return nil, nil, 0
}

// handleUmount2 unmounts a filesystem in the server's mount namespace.
func handleUmount2(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) < 5 {
		return nil, nil, rejectFds(fdArgs)
	}
	flags := UmountFlags(binary.LittleEndian.Uint32(payload[0:4]))
	fields, err := parseNulFields(payload[4:], 1)
	if err != nil {
		return nil, nil, int32(syscall.EINVAL)
	}
	if err := syscall.Unmount(fields[0], int(flags)); err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return nil, nil, 0
}

// handleChroot changes the server's root directory.
func handleChroot(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) < 1 {
		return nil, nil, rejectFds(fdArgs)
	}
	fields, err := parseNulFields(payload, 1)
	if err != nil {
		return nil, nil, int32(syscall.EINVAL)
	}
	if err := syscall.Chroot(fields[0]); err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return nil, nil, 0
}

// handlePivotRoot moves the server's mount-namespace root.
func handlePivotRoot(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) < 2 {
		return nil, nil, rejectFds(fdArgs)
	}
	fields, err := parseNulFields(payload, 2)
	if err != nil {
		return nil, nil, int32(syscall.EINVAL)
	}
	if err := syscall.PivotRoot(fields[0], fields[1]); err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return nil, nil, 0
}

// handlePrctl runs prctl in the server. The generic encoding is
// [option u64][arg2..arg5 u64×4] with the syscall's value as the reply; the
// comm options carry server-side buffers instead: PR_SET_NAME is
// [option u64][name NUL-terminated] and PR_GET_NAME is [option u64] with
// the 16-byte comm buffer as the reply.
func handlePrctl(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) < 8 {
		return nil, nil, rejectFds(fdArgs)
	}
	option := PrctlOption(binary.LittleEndian.Uint64(payload[0:8]))
	switch option {
	case PR_SET_NAME:
		name := payload[8:]
		if len(name) == 0 || name[len(name)-1] != 0 || len(name) > commNameLen {
			return nil, nil, int32(syscall.EINVAL)
		}
		var buf [commNameLen]byte
		copy(buf[:], name[:len(name)-1])
		_, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, uintptr(option), uintptr(unsafe.Pointer(&buf[0])), 0, 0, 0, 0)
		runtime.KeepAlive(buf)
		return nil, nil, int32(errno)
	case PR_GET_NAME:
		if len(payload) != 8 {
			return nil, nil, int32(syscall.EINVAL)
		}
		var buf [commNameLen]byte
		_, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, uintptr(option), uintptr(unsafe.Pointer(&buf[0])), 0, 0, 0, 0)
		runtime.KeepAlive(buf)
		if errno != 0 {
			return nil, nil, int32(errno)
		}
		return buf[:], nil, 0
	}
	if len(payload) != 40 {
		return nil, nil, int32(syscall.EINVAL)
	}
	var args [4]uintptr
	for i := range args {
		args[i] = uintptr(binary.LittleEndian.Uint64(payload[8+i*8 : 16+i*8]))
	}
	r1, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, uintptr(option), args[0], args[1], args[2], args[3], 0)
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	return binary.LittleEndian.AppendUint64(nil, uint64(r1)), nil, 0
}

// handlePrlimit gets/sets one resource limit of the server process. The
// payload is [resource u32][has_new u32][new_cur u64][new_max u64]; the
// reply always carries the previous limit as [cur u64][max u64].
func handlePrlimit(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) != 24 { // resource u32 | hasNew u32 | cur u64 | max u64
		return nil, nil, rejectFds(fdArgs)
	}
	resource := uintptr(binary.LittleEndian.Uint32(payload[0:4]))
	var newRL syscall.Rlimit
	newp := uintptr(0)
	if binary.LittleEndian.Uint32(payload[4:8]) != 0 {
		newRL.Cur = binary.LittleEndian.Uint64(payload[8:16])
		newRL.Max = binary.LittleEndian.Uint64(payload[16:24])
		newp = uintptr(unsafe.Pointer(&newRL))
	}
	var oldRL syscall.Rlimit
	_, _, errno := syscall.RawSyscall6(syscall.SYS_PRLIMIT64, 0, resource, newp, uintptr(unsafe.Pointer(&oldRL)), 0, 0)
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	body := binary.LittleEndian.AppendUint64(nil, oldRL.Cur)
	body = binary.LittleEndian.AppendUint64(body, oldRL.Max)
	return body, nil, 0
}

// handleSchedSetAffinity pins the server's calling thread to the mask in
// the payload: [length u32][mask bytes].
func handleSchedSetAffinity(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) < 4 {
		return nil, nil, rejectFds(fdArgs)
	}
	n := int(binary.LittleEndian.Uint32(payload[0:4]))
	if n < 8 || n > cpuSetBits/8 || len(payload)-4 < n {
		return nil, nil, int32(syscall.EINVAL)
	}
	mask := payload[4 : 4+n]
	_, _, errno := syscall.RawSyscall(syscall.SYS_SCHED_SETAFFINITY, 0, uintptr(n), uintptr(unsafe.Pointer(&mask[0])))
	return nil, nil, int32(errno)
}

// handleSchedGetAffinity returns the server's calling thread's CPU mask as
// [length u32][mask bytes].
func handleSchedGetAffinity(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) != 0 {
		return nil, nil, rejectFds(fdArgs)
	}
	mask := make([]byte, cpuSetBits/8)
	n, _, errno := syscall.RawSyscall(syscall.SYS_SCHED_GETAFFINITY, 0, uintptr(len(mask)), uintptr(unsafe.Pointer(&mask[0])))
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	if n == 0 || uintptr(len(mask)) < n {
		return nil, nil, int32(syscall.EINVAL)
	}
	body := binary.LittleEndian.AppendUint32(nil, uint32(n))
	return append(body, mask[:n]...), nil, 0
}

// handleSchedYield yields the server's CPU.
func handleSchedYield(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) != 0 {
		return nil, nil, rejectFds(fdArgs)
	}
	_, _, errno := syscall.RawSyscall(syscall.SYS_SCHED_YIELD, 0, 0, 0)
	return nil, nil, int32(errno)
}

// handleNice adjusts the server thread's nice value and replies with the
// new one. It reads the current value (getpriority's raw return is 20
// minus the nice), adds the increment clamped to the kernel range, and
// sets it back — the same sequence libc's nice() uses.
func handleNice(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) != 4 {
		return nil, nil, rejectFds(fdArgs)
	}
	inc := int(int32(binary.LittleEndian.Uint32(payload)))
	prio, _, errno := syscall.RawSyscall(syscall.SYS_GETPRIORITY, 0, 0, 0)
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	nice := 20 - int(prio) + inc
	if nice < minNice {
		nice = minNice
	}
	if nice > maxNice {
		nice = maxNice
	}
	_, _, errno = syscall.RawSyscall(syscall.SYS_SETPRIORITY, 0 /* PRIO_PROCESS */, 0, uintptr(int64(nice)))
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	return binary.LittleEndian.AppendUint64(nil, uint64(int64(nice))), nil, 0
}

// handleProcVMRead returns the memory at [addr, addr+n) in this process,
// read with process_vm_readv so unmapped addresses fail with EFAULT
// instead of faulting the server.
func handleProcVMRead(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if fdArgs != nil {
		return nil, nil, rejectFds(fdArgs)
	}
	if len(payload) != 12 {
		return nil, nil, int32(syscall.EINVAL)
	}
	addr := uintptr(binary.LittleEndian.Uint64(payload[0:8]))
	length := binary.LittleEndian.Uint32(payload[8:12])
	if length > rsyscall.MaxBody {
		return nil, nil, int32(syscall.EINVAL)
	}
	data, err := procvmSelfRead(os.Getpid(), addr, int(length))
	if err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return data, nil, 0
}

// handleProcVMWrite writes the payload bytes at addr in this process, with
// process_vm_writev so unmapped addresses fail with EFAULT.
func handleProcVMWrite(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if fdArgs != nil {
		return nil, nil, rejectFds(fdArgs)
	}
	if len(payload) < 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	addr := uintptr(binary.LittleEndian.Uint64(payload[0:8]))
	if err := procvmSelfWrite(os.Getpid(), addr, payload[8:]); err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return nil, nil, 0
}
