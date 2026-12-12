// Package persistent ports tasks/persistent layer: threads
// whose server process outlives the client connection that created it, so
// the server's state — its file descriptors, its arena memory — survives
// disconnects and reconnects.
//
// A persistent server is a process serving the rsyscall wire protocol v2
// (design.md "Wire protocol (v2)") over a unix socket, with two differences
// from a plain thread server: connections are served sequentially against
// one shared state (a per-connection arena would break reconnection), and
// the exit policy is explicit rather than tied to one connection.
//
// Server modes, entered via ServeIfServer from the binary's main (or a test
// binary's TestMain, before m.Run):
//
//	--serve-unix=PATH              bind a unix socket at PATH and serve
//	                               connections on it until shutdown
//	--persistent-detach-probe=PATH spawn a persistent server at PATH,
//	                               detach it, and exit — the probe behind
//	                               the survives-parent-exit test
//
// Lifecycle: before it is detached, the server is tied to its connections —
// like a plain thread server is tied to its command socket, the server
// exits when the connection it is serving ends. The detach op (0x70) cuts
// that tie: a detached server keeps serving connections until it is told to
// shut down (op 0x71) or killed, which is what makes it survive its
// spawner's exit. A server that exits cleanly removes its socket node; a
// crashed one leaves a stale node behind, and the next spawn removes it.
//
// Op numbers (design.md "Op number registry", range 0x70–0x77):
//
//	0x70 persistent-detach     cut the server's connection lifetime tie
//	0x71 persistent-shutdown   stop serving and exit after the reply
//	0x72 persistent-getpid     the server's pid, for tests and monitoring
//
//	0x73–0x77 are reserved for this range, unregistered.
//
// The design.md registry row also lists "bind-serve-socket" and
// "serve-stdio" in this range: binding and serving happen at server startup
// through the --serve-unix mode rather than as a wire op, because the
// persistent server is its own process; "serve-stdio" is the ssh transport
// of tasks/ssh (design.md "Tasks layer"), a separate package.
//
// The persistent wire serves this package's ops plus the core ops a
// persistent client needs — 0x00 ping, 0x04/0x05/0x06 mem-arena/read/write
// against the shared arena, 0x07 fd-dup, 0x08 fd-close, 0x0B fd-install —
// with the same payload formats as core. Ops owned by other domain packages
// are not served here.
package persistent
