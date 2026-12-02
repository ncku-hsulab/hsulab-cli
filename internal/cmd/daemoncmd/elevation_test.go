package daemoncmd

import (
	"errors"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

func TestElevationErrorSaysWhatToRun(t *testing.T) {
	defer i18n.Set(i18n.English)()
	win := clierr.AsError(elevationError("windows", "hsulab daemon install --yes"))
	if win.Code != "not_elevated" || !strings.Contains(win.Hint, `"Run as administrator"`) || !strings.Contains(win.Hint, "hsulab daemon install --yes") || strings.Contains(win.Hint, "sudo") {
		t.Fatalf("windows: %+v", win)
	}
	unix := clierr.AsError(elevationError("linux", "hsulab daemon genesis"))
	if unix.Hint != "run: sudo hsulab daemon genesis" {
		t.Fatalf("linux: %+v", unix)
	}
	// A missing sudo is reported with what to run.
	if e := clierr.AsError(elevatedRunError(errors.New("sudo: not found"), "linux", []string{"daemon", "install"})); e.Code != "not_elevated" {
		t.Fatalf("missing sudo: %+v", e)
	}
	if installHint("windows") == installHint("darwin") {
		t.Fatal("install hint must differ per platform")
	}
}
