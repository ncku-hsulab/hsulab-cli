//go:build windows

package localapi

import "syscall"

// wsaeaddrinuse is WSAEADDRINUSE (10048): the error a Winsock bind returns when another socket holds the address and
// port. The syscall package does not export it.
const wsaeaddrinuse = syscall.Errno(10048)

// addrInUse is the error a bind returns when another socket holds the address and port.
var addrInUse error = wsaeaddrinuse
