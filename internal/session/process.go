package session

import "time"

// Process identifies a process that leads its own process group, also after
// its PID has been given to another one.
type Process struct {
	PID        int    `json:"pid"`
	BootID     string `json:"boot_id"`
	StartTicks uint64 `json:"start_ticks"`
}

// IdentifyProcess describes the running process pid.
func IdentifyProcess(pid int) Process {
	ticks, _, _ := readProcStat(pid)
	return Process{PID: pid, BootID: readBootID(), StartTicks: ticks}
}

// Alive reports whether exactly this process still runs.
func (p Process) Alive() bool {
	ticks, pgrp, ok := readProcStat(p.PID)
	return ok && p.StartTicks != 0 && ticks == p.StartTicks && pgrp == p.PID && p.BootID == readBootID()
}

// Terminate stops the process and its group. It does nothing when the process
// is gone, even if another one has its PID now.
func (p Process) Terminate(grace time.Duration) {
	if p.Alive() {
		terminateProcessGroup(p.PID, grace)
	}
}
