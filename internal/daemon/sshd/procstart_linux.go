package sshd

import (
	"bytes"
	"errors"
	"os"
	"strconv"
	"strings"
)

// procStart returns the start time of pid in clock ticks since boot (/proc/<pid>/stat field 22). It is only compared
// with the value recorded for the same pid, so a reused pid has a different start time.
func procStart(pid int) (int64, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, err
	}
	// The command name in field 2 is in parentheses and may contain spaces, so the fields are read after the last ')'.
	i := bytes.LastIndexByte(data, ')')
	if i < 0 {
		return 0, errors.New("process stat has no command name")
	}
	f := strings.Fields(string(data[i+1:]))
	// f[0] is field 3 (state), so field 22 (starttime) is f[19].
	if len(f) < 20 {
		return 0, errors.New("process stat is short")
	}
	return strconv.ParseInt(f[19], 10, 64)
}
