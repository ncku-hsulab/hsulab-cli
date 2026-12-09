package sshd

import (
	"errors"

	"golang.org/x/sys/unix"
)

// procStart returns the process start time in microseconds since the epoch (kinfo_proc p_starttime). It is only
// compared with the value recorded for the same pid, so a reused pid has a different start time.
func procStart(pid int) (int64, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, err
	}
	st := kp.Proc.P_starttime
	if st.Sec == 0 {
		return 0, errors.New("no such process")
	}
	return st.Sec*1_000_000 + int64(st.Usec), nil
}
