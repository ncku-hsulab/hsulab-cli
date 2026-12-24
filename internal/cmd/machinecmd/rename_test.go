package machinecmd

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
)

// Renaming is not offered, and whoever tries it is told what to do.
func TestRenameIsHiddenAndExplains(t *testing.T) {
	env := cmdtest.New(t, http.NotFoundHandler(), nil)
	cmd, _, err := NewConnectCmd(env.Factory).Find([]string{"rename"})
	if err != nil || !cmd.Hidden {
		t.Fatalf("hidden %v, %v", cmd.Hidden, err)
	}
	e := env.Run(NewConnectCmd, "rename", "gpu1", "gpu2")
	if e == nil || e.Code != "rename_unavailable" || !strings.Contains(e.Hint, "hsulab connect machine add --name") {
		t.Fatalf("got %+v", e)
	}
}
