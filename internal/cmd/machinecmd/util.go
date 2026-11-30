package machinecmd

import (
	"bytes"
	"context"
	"io"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

// contextT is context.Context, named for the signatures above.
type contextT = context.Context

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// enrollmentKey loads the CLI device key for the signed-in Portal.
func enrollmentKey(f *cmdutil.Factory) (*deviceKey, error) {
	cfg, err := f.Config()
	if err != nil {
		return nil, err
	}
	return loadDeviceKey(cfg.PortalURL())
}

var _ = policy.KeyIDFor
