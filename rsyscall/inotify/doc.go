// Package inotify ports rsyscall's inotify and inotify_watch modules: an
// inotify instance created in a thread's context, watches added to it, and
// a small watch API streaming parsed events over a channel.
//
// Op numbers owned by this package (design.md "Op number registry", range
// 0x60-0x67):
//
//	0x60 inotify-init1     flags u32 LE → near fd u32 LE + SCM copy
//	0x61 inotify-add-watch near u32 LE, mask u32 LE, path bytes → wd i32 LE
//	0x62 inotify-rm-watch  near u32 LE, wd i32 LE → empty
//
// 0x63-0x67 remain unassigned in the range. The handlers above run in the
// thread's server; on the local thread the same syscalls run directly in
// this process.
package inotify
