package machinecmd

import (
	"context"
	"os"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// The tests never read the hsulabd of the computer they run on: by default none answers.
func TestMain(m *testing.M) {
	localStatus = func(context.Context) (localapi.Status, bool) { return localapi.Status{}, false }
	os.Exit(m.Run())
}
