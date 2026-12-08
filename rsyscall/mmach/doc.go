// Package mmach ports modules sys.mman, sys.mount,
// sys.prctl, sys.resource, sched, and far: syscalls for memory mappings,
// mounts and roots, process control, resource limits, and scheduling, plus
// the namespace identity tags (PidNS, AddressSpace, UserNS) recorded on
// threads at clone time.
//
// Every syscall runs in the given thread's context: the local thread
// executes it directly in this process, a remote thread dispatches its
// registered op over the wire through rsyscall.Thread.Call, and the
// server-side handlers in this package run the syscall in the server
// process. Errors come back with syscall.Errno preserved, so errors.Is
// works across the wire.
//
// Op numbers (design.md "Op number registry", mmach range 0x50–0x5F):
//
//	0x50 mmap                0x57 prctl                 0x5B sched_yield
//	0x51 munmap              0x58 prlimit               0x5C nice
//	0x52 mprotect            0x59 sched_setaffinity     0x5D ns-ident
//	0x53 mount               0x5A sched_getaffinity     0x5E procvm-read
//	0x54 umount2                                        0x5F procvm-write
//	0x55 chroot
//	0x56 pivot_root
//
// ns-ident (0x5D) serves the namespace tags: the server reports the inode
// identities of its /proc/self/ns files so the tags can be discovered for
// threads that were cloned without this package.
// procvm-read/procvm-write (0x5E/0x5F) serve the memory transports that
// address arbitrary mappings — the ram allocator's mappings are not arena
// chunks, so the arena-restricted mem ops cannot reach them: they move
// bytes with process_vm_readv/writev, which fail with EFAULT on unmapped
// addresses instead of crashing the server.
//
// Conventions: no methods on core types — syscalls are package-level
// functions taking the thread, and MemoryMapping is this package's wrapper
// type. None of these ops transmit or return fds: mmap's file descriptor
// must already live in the target thread, and its near number travels in
// the payload (rsyscall.FileDescriptor.Near fetches it).
package mmach
