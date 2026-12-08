// Package unistd ports rsyscall's unistd syscalls and stdlib file helpers
// (rsyscall.unistd and rsyscall.std) to the Go port: file
// descriptors are opened, read, written, duplicated, and listed inside a
// Thread's context, with the fd handle model carried by this package's FD
// wrapper rather than the core FileDescriptor, whose fields domain
// packages cannot reach.
//
// Op numbers:
//
//	0x10 open        0x15 close       0x1A pipe2
//	0x11 openat      0x16 dup2        0x1B fsync
//	0x12 read        0x17 dup3        0x1C ftruncate
//	0x13 write       0x18 readv
//	0x14 lseek       0x19 writev
//
//	getrandom, getdents64, and faccessat are assigned 0x1D-0x1F,
//	but the core's placeholder registrations
//	(mkdir/chdir/mkdtemp) own those numbers and duplicate registration
//	panics; until integration migrates the placeholders out of core they
//	are registered at the temporary numbers below.
//
//	0x88 getrandom   0x89 getdents64   0x8A faccessat
//
// Wire payloads (u32/i32/u16 little-endian; strings NUL-terminated):
//
//	open        flags u32 | mode u32 | path\0                  -> near u32
//	openat      dirfd i32 | flags u32 | mode u32 | path\0      -> near u32
//	read        near u32 | count u32                           -> data
//	write       near u32 | data                                -> written u32
//	lseek       near u32 | offset i64 | whence u32             -> offset i64
//	close       near u32                                       -> (empty)
//	dup2        old u32 | new u32                              -> new u32
//	dup3        old u32 | new u32 | flags u32                  -> new u32
//	readv       near u32 | iovcnt u16 | len u32 ...            -> data
//	writev      near u32 | iovcnt u16 | len u32 ... | data     -> written u32
//	pipe2       flags u32                                      -> read u32 | write u32
//	fsync       near u32                                       -> (empty)
//	ftruncate   near u32 | size i64                            -> (empty)
//	getrandom   length u32 | flags u32                         -> bytes
//	getdents64  near u32 | count u32                           -> dirent64 bytes
//	faccessat   dirfd i32 | mode u32 | flags u32 | path\0      -> (empty)
//
// Fds created by an op live in the thread and are addressed by near
// number; no SCM_RIGHTS rides in either direction (the parent-side copy
// the core fd model expects is fetched lazily by the first Dup or MoveTo
// on the Handle() bridge). Data moves through the reply body and request
// payload, chunked at the wire limits: reads at 0xFFFF-2 bytes per op,
// writes at 0xFFFF-4.
package unistd
