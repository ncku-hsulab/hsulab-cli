//go:build !connect2 || !windows

package daemoncmd

import "context"

func cleanupMeshDNS(context.Context, Host) error { return nil }
