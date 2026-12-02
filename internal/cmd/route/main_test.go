package route

import (
	"os"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

// The route tests read the English messages.
func TestMain(m *testing.M) {
	i18n.Set(i18n.English)
	os.Exit(m.Run())
}
