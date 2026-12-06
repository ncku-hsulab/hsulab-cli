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
	// The hint names this binary's full path: `sudo hsulab` is "command not found" outside sudo's secure_path.
	if unix.Hint != "run: sudo "+sudoCommandLine("hsulab daemon genesis") || strings.Contains(unix.Hint, "sudo hsulab ") || !strings.HasSuffix(unix.Hint, " daemon genesis") {
		t.Fatalf("linux: %+v", unix)
	}
	// A missing sudo is reported with what to run.
	if e := clierr.AsError(elevatedRunError(errors.New("sudo: not found"), "linux", []string{"daemon", "install"})); e.Code != "not_elevated" {
		t.Fatalf("missing sudo: %+v", e)
	}
	// `hsulab daemon install` asks sudo itself: the hint never says to type sudo.
	if strings.Contains(installHint("linux"), "sudo hsulab") {
		t.Fatalf("install hint: %q", installHint("linux"))
	}
	if installHint("windows") == installHint("darwin") {
		t.Fatal("install hint must differ per platform")
	}
}
