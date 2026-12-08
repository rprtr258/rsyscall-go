# Step — `rsyscall/tasks/persistent` report

## What was implemented

Package `rsyscall/tasks/persistent` (design.md "Tasks layer", first bullet;
plan step 2h): persistent rsyscall servers that outlive the client
connection that created them, with server state — near fds, arena memory —
shared across reconnects. Self-contained client and server plumbing inside
the package: the core's client roundtrip and serving loop are unexported,
so the package speaks the same protocol v2 with its own framing code
(`wire.go`, shared by both sides) and never touches core internals.

### Server modes (`server.go`)

- `--serve-unix=PATH`: bind a unix socket at PATH (removing a stale node
  first), then serve connections sequentially — one accepted connection at
  a time, one serving goroutine, one shared `serverState` (arena chunks +
  lifecycle flags, no locks needed). ServeIfServer detects the flag in argv
  before testing.Main parses the flag set; every binary that can be started
  as a persistent server (and test binaries via TestMain) calls
  `persistent.ServeIfServer()` first.
- `--persistent-detach-probe=PATH`: spawn a persistent server at PATH,
  detach it, and exit — the probe that makes "a detached server survives
  parent exit" directly testable.
- Exit policy: after a served connection ends, an undetached server exits
  (its lifetime is tied to its connection, like a plain thread server's is
  to its command socket); a detached server keeps serving until shutdown or
  kill. A clean exit removes the socket node.

### Op numbers (design.md "Op number registry", range 0x70–0x77)

| Op   | Name                | Payload → reply                                       |
| ---- | ------------------- | ----------------------------------------------------- |
| 0x70 | `persistent-detach`  | none → ok; cuts the connection lifetime tie           |
| 0x71 | `persistent-shutdown`| none → ok; server exits after the reply               |
| 0x72 | `persistent-getpid`  | none → u32 LE pid                                     |
| 0x73–0x77 | reserved for this range, unregistered | |

Registered in `init()` via `rsyscall.RegisterOp` with these exact numbers,
so re-exec'd servers know them. The serving loop additionally dispatches
mirrored core ops with identical payload formats — 0x00 ping, 0x04/0x05/0x06
mem-arena/read/write against the shared arena, 0x07 fd-dup, 0x08 fd-close,
0x0B fd-install — because the registry's handlers are bound to core's
per-connection `ServerConn`, which has no shared arena. The `s *ServerConn`
parameter of the registered handlers is unused by design: persistent state
is server-global, not per-connection.

### Client (`persistent.go`)

- `PersistentThread` — one client connection; roundtrips serialized per
  connection with a mutex, like a core Thread. All server state is
  server-side, so a `Pointer` allocated over one connection is readable
  through any later connection.
- `Spawn(path)` — fork-execs the current binary with `--serve-unix=PATH`
  (stdio only), then dials with a 2 s retry budget while the child binds;
  kills and reaps the child when dialing fails.
- `Dial(path)` — one connect attempt plus a ping handshake.
- `SpawnOnThread(th, path, fds...)` — execs the persistent server on a core
  thread (thread consumed, exec'd process reaped by the core reaper); the
  passed handles land at fds 3, 4, 5, ... in the server.
- `Detach()` (op 0x70) then drops the connection; `Shutdown()` (op 0x71)
  then drops it; `Close()` drops it without an op.
- `Getpid()`, `InstallFDs([]*os.File) → nears` (0x0B), `DupFD(near) →
  *os.File` SCM copy (0x07), `CloseFD(near)` (0x08).
- `Malloc/Write/Read` over a `Pointer` — bump allocator over 1 MiB shared
  arena chunks, chunked at the same wire limits as core (maxPayload−8
  writes, maxBody reads).

### Tests (`persistent_test.go`, all real syscall assertions, Linux-only)

- `TestSpawnDetachReconnect` — spawn, getpid, malloc+write, install a pipe
  end, detach, reconnect: same pid, arena bytes intact, and the inherited
  fd still writable through a `DupFD` copy read back on the pipe.
- `TestSpawnOnThreadInheritedFD` — `NewTestThread` + `InheritFD/MoveTo` +
  `SpawnOnThread`; the exec-inherited fd 3 is dup'd out and used after the
  exec killed the original connection.
- `TestUndetachedServerExitsOnDisconnect` — negative control: without
  detach, dropping the connection exits the server and the socket node is
  gone (dial fails).
- `TestDetachedServerSurvivesSpawnerExit` — the probe child spawns,
  detaches, exits; the test dials the surviving server and shuts it down.
- `TestSpawnUnregistersStaleSocket` — a stale node at the path does not
  block a spawn; clean shutdown removes the node.
- All child processes are reaped (via `Wait4` polling or the core reaper);
  the suite leaks no processes.

## Deviations and notes

- `PersistentThread.Dial(path)` is the package-level function
  `persistent.Dial(path)`: Go has no static methods, and the brief forbids
  methods on core types (this is a package-local type, but constructors are
  package-level functions in Go).
- design.md's registry row lists "bind-serve-socket" and "serve-stdio" in
  this range: binding and serving happen at server startup through the
  `--serve-unix` mode rather than as a wire op, because the persistent
  server is its own process — a wire op would need a client connection to a
  server that has no socket yet. "serve-stdio" is the ssh transport of
  tasks/ssh (design.md "Tasks layer"), a separate package.
- The persistent wire serves only this package's ops plus the mirrored core
  set listed above; ops owned by other domain packages (unistd, socket, …)
  are not served by a persistent server.
- Detach/shutdown on a server that runs no persistent serving loop (plain
  rsyscall server that received op 0x70/0x71) are documented no-ops; core
  owns that server's lifecycle. `persistent-getpid` answers anywhere.
- Sequential serving means a second connection waits in the backlog while
  one is being served; clients should drop their connection before
  reconnecting (Detach does this by design).

## Verification

Throttled, in `/tmp/rsy-parallel/persistent` (never parallel go
invocations, no -race):

```
$ env GOMAXPROCS=2 go build -p 2 ./...
exit 0
$ env GOMAXPROCS=2 go vet -p 2 ./...
exit 0
$ env GOMAXPROCS=2 go test -p 1 -parallel 2 -count=1 ./rsyscall/...
ok  	integration/rsyscall	1.777s
ok  	integration/rsyscall/struct	0.002s
ok  	integration/rsyscall/tasks/persistent	0.065s
```

Verbose tail for this package:

```
--- PASS: TestSpawnDetachReconnect (0.01s)
--- PASS: TestSpawnOnThreadInheritedFD (0.02s)
--- PASS: TestUndetachedServerExitsOnDisconnect (0.01s)
--- PASS: TestDetachedServerSurvivesSpawnerExit (0.02s)
--- PASS: TestSpawnUnregistersStaleSocket (0.01s)
ok  	integration/rsyscall/tasks/persistent
```

Run twice more for stability; no leaked server processes after runs.
