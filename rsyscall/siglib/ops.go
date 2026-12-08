package siglib

import "integration/rsyscall"

// Op numbers owned by siglib, per design.md "Op number registry"
// (0x40–0x4F). The numbers must match the design table exactly:
// registering an op number twice panics, so the ranges partition the
// registry between the parallel domain packages.
const (
	opSigprocmask    byte = 0x40
	opKill           byte = 0x41
	opSignalfd       byte = 0x42
	opEventfd        byte = 0x43
	opTimerfdCreate  byte = 0x44
	opTimerfdSettime byte = 0x45
	opMemfdCreate    byte = 0x46
	opClockGettime   byte = 0x47
)

func init() {
	rsyscall.RegisterOp(opSigprocmask, "sigprocmask", handleSigprocmask)
	rsyscall.RegisterOp(opKill, "kill", handleKill)
	rsyscall.RegisterOp(opSignalfd, "signalfd", handleSignalfd)
	rsyscall.RegisterOp(opEventfd, "eventfd", handleEventfd)
	rsyscall.RegisterOp(opTimerfdCreate, "timerfd-create", handleTimerfdCreate)
	rsyscall.RegisterOp(opTimerfdSettime, "timerfd-settime", handleTimerfdSettime)
	rsyscall.RegisterOp(opMemfdCreate, "memfd-create", handleMemfdCreate)
	rsyscall.RegisterOp(opClockGettime, "clock-gettime", handleClockGettime)
}
