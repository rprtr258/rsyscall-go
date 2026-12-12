// Package environ ports the rsyscall "environ" module:
// the environment of a thread as a manipulable map, plus the which(1) helper
// resolving a program name through the thread's PATH.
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
//	0x6A–0x6F          unused, reserved for this package
//
// Ops are registered in init(), so servers re-exec'd from any binary
// importing this package serve them without further setup. The private
// faccessat (0x69) is an implementation detail of Which; the public
// faccessat belongs to rsyscall/unistd's range.
//
// Environment snapshots of server threads include the RSYSCALL_SERVER=1
// marker the servers run under. Passing Mkenv() output as Command.Env is
// safe — the exec path strips the marker from the base environment before
// layering — but a marker entry added deliberately would propagate into the
// exec'd program.
package environ
