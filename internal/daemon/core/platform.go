package core

import "runtime"

// hostOS names the operating system in Hello.
func hostOS() string { return runtime.GOOS }
