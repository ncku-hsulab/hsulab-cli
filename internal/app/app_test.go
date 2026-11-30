package app

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// An ended ssh proxy tunnel exits non-zero without printing anything: ssh already reported the session.
func TestSilentTunnelEndExitsWithoutMessage(t *testing.T) {
	streams, _, _, errOut := iostreams.Test()
	f := &cmdutil.Factory{IOStreams: streams}
	code := reportError(f, fmt.Errorf("proxy: %w", clierr.ErrSilent))
	if code != int(clierr.ExitError) || code == 0 {
		t.Fatalf("exit = %d, want non-zero %d", code, clierr.ExitError)
	}
	if errOut.Len() != 0 {
		t.Fatalf("silent exit printed %q", errOut.String())
	}
	_ = bytes.MinRead
}

// Other failures still print their message.
func TestOtherErrorsStillPrint(t *testing.T) {
	streams, _, _, errOut := iostreams.Test()
	f := &cmdutil.Factory{IOStreams: streams}
	if code := reportError(f, clierr.UsageError("bad")); code == 0 || errOut.Len() == 0 {
		t.Fatalf("code %d, stderr %q", code, errOut.String())
	}
}
