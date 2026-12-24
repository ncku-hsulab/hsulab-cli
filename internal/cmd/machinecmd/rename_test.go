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
	if e == nil || e.Code != "rename_unavailable" || !strings.Contains(e.Hint, "HsuLab Connect") {
		t.Fatalf("got %+v", e)
	}
	// Removing the machine would end its grants and URLs: never the advice for a new name.
	if strings.Contains(e.Hint, "machine add") || strings.Contains(e.Hint, "remove") {
		t.Fatalf("harmful advice: %s", e.Hint)
	}
}
