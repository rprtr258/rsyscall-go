// Package user is namespace setup for a thread, the way rsyscall's Thread.unshare_user
// does it. UnshareUser moves a thread's server process into a new user
// namespace with a single 0 → real-uid/gid mapping line — the standard
// unprivileged mapping, where the writing process's effective uid matches
// the outside id (user_namespaces(7)) — and re-execs the server inside the
// namespace, so the thread comes back as a fresh process running as uid 0
// on its existing connection.
//
// The unshare cannot run inside a live server: a Go process's threads
// share filesystem attributes (the runtime clones with CLONE_FS), and
// unshare(CLONE_NEWUSER) refuses exactly that with EINVAL. The op therefore
// clone(SIGCHLD)s a single-threaded child, which performs the unshare and
// signals; the server then writes the child's /proc/<pid>/setgroups,
// uid_map, and gid_map (the procfs instance is mounted in the parent
// namespace, so the child itself could not open them for writing), and the
// child execs the server binary on fd 3.
//
// Op numbers ("Op number registry", user range 0x78–0x7F):
//
//	0x78 unshare-user  0x79 userns-info
package user

import "integration/rsyscall"

// Op numbers owned by this package, user range 0x78–0x7F.
const (
	// OpUnshareUser sets up a user namespace on the thread's server:
	// unshare(CLONE_NEWUSER) in a forked single-threaded child, deny
	// setgroups, map 0 to the real uid/gid, re-exec the server inside the
	// namespace, and hand the main connection over to it.
	OpUnshareUser byte = 0x78
	// OpUsernsInfo reports the server's uid/gid and its parsed
	// /proc/self/uid_map and gid_map, for tests and callers that need to
	// observe the namespace from outside.
	OpUsernsInfo byte = 0x79
)

func init() {
	rsyscall.RegisterOp(OpUnshareUser, "unshare-user", handleUnshareUser)
	rsyscall.RegisterOp(OpUsernsInfo, "userns-info", handleUsernsInfo)
}
