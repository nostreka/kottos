package sandbox

import "syscall"

// denyInspection keeps other processes of the environment from reading the
// memory and descriptors of this one.
func denyInspection() error {
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0); errno != 0 {
		return errno
	}
	return nil
}
