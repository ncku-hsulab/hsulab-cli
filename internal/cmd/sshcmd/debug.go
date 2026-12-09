package sshcmd

import (
	"fmt"
	"os"
)

// debugf writes to stderr only when HSULAB_DEBUG is set. ssh runs `hsulab connect ssh cert --ensure` for every
// connection, so its transient failures stay out of the terminal unless someone asks for them.
func debugf(format string, args ...any) {
	if os.Getenv("HSULAB_DEBUG") == "" {
		return
	}
	_, _ = fmt.Fprintf(os.Stderr, format+"\n", args...)
}
