package route

import (
	"context"
	"os"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

// The route tests read the English messages.
func TestMain(m *testing.M) {
	i18n.Set(i18n.English)
	// A developer's own hsulabd must not turn the expose tests into Connect exposures.
	localMachineID = func(context.Context) (string, bool) { return "", false }
	os.Exit(m.Run())
}
