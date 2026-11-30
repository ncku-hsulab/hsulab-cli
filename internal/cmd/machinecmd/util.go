package machinecmd

import (
	"bytes"
	"context"
	"io"
	"os"
	"runtime"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

// contextT is context.Context, named for the signatures above.
type contextT = context.Context

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// isRoot reports whether the process runs as root (Unix) or on Windows with Administrator rights.
func isRoot() bool {
	if runtime.GOOS == "windows" {
		return true // Windows method A is reached through an elevated shell; the daemon checks rights
	}
	return os.Geteuid() == 0
}

// enrollmentKey loads the CLI device key for the signed-in Portal.
func enrollmentKey(f *cmdutil.Factory) (*deviceKey, error) {
	cfg, err := f.Config()
	if err != nil {
		return nil, err
	}
	return loadDeviceKey(cfg.PortalURL())
}

var _ = policy.KeyIDFor
