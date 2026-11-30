//go:build darwin || linux

package daemoncmd

import "os"

func isElevated() bool { return os.Geteuid() == 0 }

// currentSID is unused on Unix; owners are identified by UID.
func currentSID() (string, error) { return "", nil }
