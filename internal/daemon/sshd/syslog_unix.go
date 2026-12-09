//go:build !windows && !plan9 && !js && !wasip1

package sshd

import "log/syslog"

// systemLog writes one line to the local system log (/dev/log: journald or syslogd) with tag hsulabd-principals and
// facility auth, warning for a refusal and info for an allowed login. The helper runs as nobody for one query, so the
// connection is opened per line. Without a system log the line is dropped: the answer to sshd does not depend on it.
func systemLog(refused bool, line string) {
	prio := syslog.LOG_AUTH | syslog.LOG_INFO
	if refused {
		prio = syslog.LOG_AUTH | syslog.LOG_WARNING
	}
	w, err := syslog.New(prio, "hsulabd-principals")
	if err != nil {
		return
	}
	defer func() { _ = w.Close() }()
	if refused {
		_ = w.Warning(line)
		return
	}
	_ = w.Info(line)
}
