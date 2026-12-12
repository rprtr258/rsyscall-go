// Package rsyscall is the core of rsyscall: a Thread is
// a process running this module's binary in server mode that takes syscalls
// over a unix socketpair, together with the wire protocol connecting them,
// the op registry domain packages extend, and the FileDescriptor handle
// model.
//
// Op numbers owned by core:
//
//	0x00 ping          0x04 mem-arena     0x07 fd-dup
//	0x01 spawn         0x05 mem-read      0x08 fd-close
//	0x02 waitpid       0x06 mem-write     0x09 attach-monitor
//	0x03 exit
//
//	* exec and fd-install are core-owned numbers not listed in the
//	  registry table; they are reserved for the
//	  exec/monitor and cross-task fd domains.
//
// mkdir/chdir/mkdtemp are re-expressed here and permanently core-owned at
// 0x0C-0x0E (core range). The socket range 0x28-0x37 is owned by
// rsyscall/socket, which registers its ops in init and provides both the
// client and server side; core sends no socket ops of its own.
package rsyscall
