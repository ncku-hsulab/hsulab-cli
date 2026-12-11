//go:build !windows

package localapi

import "syscall"

// addrInUse is the error a bind returns when another socket holds the address and port.
var addrInUse error = syscall.EADDRINUSE
