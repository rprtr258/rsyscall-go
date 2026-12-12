// Package environ ports the rsyscall "environ" module: the environment of a thread as a
// manipulable map, plus stdlib-style helpers (which(1) resolution,
// mkdtemp/mkstemp) that run in a thread's context.
//
// Wire ops (op number registry, environ range 0x68–0x6F):
//
//	0x68 get-environ   reply body is the server's environ as NUL-separated
//	                   KEY=VALUE entries (like /proc/<pid>/environ);
//	                   InheritFromThread fetches it once per thread and
//	                   caches the parsed Environment client-side
//	0x69 faccessat     private: accessibility check, payload [mode u32 LE]
//	                   [path], served with faccessat(AT_FDCWD, path, mode);
//	                   used by Which to test PATH candidates
//	0x6A mkdir-0700    private: mkdir(path, 0700); mkdtemp primitive
//	0x6B open-private  private: open(path, O_RDWR|O_CREAT|O_EXCL, 0600),
//	                   reply [near fd u32 LE] + SCM copy; mkstemp primitive
//	0x6C–0x6F          unused, reserved for this package
//
// Ops are registered in init(), so servers re-exec'd from any binary
// importing this package serve them without further setup. The private ops
// (0x69–0x6B) are implementation details of Which/Mkdtemp/Mkstemp; the
// public faccessat belongs to rsyscall/unistd's range.
//
// Environment snapshots of server threads include the RSYSCALL_SERVER=1
// marker the servers run under. Passing Mkenv() output as Command.Env is
// safe — the exec path strips the marker from the base environment before
// layering — but a marker entry added deliberately would propagate into the
// exec'd program.
package environ
