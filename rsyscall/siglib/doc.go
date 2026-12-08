// Package siglib ports rsyscall's signal, sys.signalfd, sys.eventfd,
// sys.timerfd, linux.memfd, and time modules to Go.
//
// Like everywhere in this port, syscalls issued with a Thread argument run
// in that thread's context: the local thread calls the syscall directly,
// remote threads go through a wire op served by the thread's server
// process. Methods on core types are forbidden across packages, so the
// API is package-level functions taking a *rsyscall.Thread, plus the
// TimerFD wrapper type for timerfd descriptors, whose settime op must
// address the descriptor inside its owning task.
//
// Op numbers (design.md "Op number registry", range 0x40–0x4F):
//
//	0x40 sigprocmask       0x41 kill            0x42 signalfd
//	0x43 eventfd           0x44 timerfd-create  0x45 timerfd-settime
//	0x46 memfd-create      0x47 clock-gettime
//
// Descriptors created by these ops are returned as *rsyscall.FileDescriptor
// handles on the descriptor inside its owning task (the local copy the op
// reply transmits via SCM_RIGHTS is closed, since a handle built with
// InheritFD fetches its own copy on first Dup, MoveTo, or exec use).
//
// A note on signal delivery for signalfd users: the kernel only queues a
// signal to a signalfd while the signal is blocked in the task that reads
// the descriptor, and this port's servers are multithreaded Go processes,
// so a signal blocked on the serving thread alone may be consumed by
// another thread of that server instead of staying pending. Block the
// signal with Sigprocmask before killing a task whose signalfd should
// receive it, and prefer signals that Go ignores by default (SIGWINCH,
// SIGCHLD) over process-fatal ones when driving a thread you keep using.
package siglib
