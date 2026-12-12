package environ

// Op numbers ("Op number registry", range 0x68-0x6F):
//
//	0x68 get-environ — the server's environ snapshot
//	0x69 faccessat   — private candidate-accessibility check for Which
const (
	opGetEnviron byte = 0x68
	opFaccessat  byte = 0x69
)

// unixAtFdcwd is AT_FDCWD: faccessat resolves the path against the current
// working directory, which is what Which checks (the thread's cwd is
// inherited over exec).
const unixAtFdcwd = -100

// Access modes for faccessat; Go's syscall package does not export them.
const (
	fOK uint32 = 0o0
	xOK uint32 = 0o1
	wOK uint32 = 0o2
	rOK uint32 = 0o4
)
