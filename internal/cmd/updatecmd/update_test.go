package updatecmd

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
	"github.com/ncku-hsulab/hsulab-cli/internal/update"
)

func TestApplyErrorNamesTheFix(t *testing.T) {
	defer i18n.Set(i18n.English)()
	denied := &update.NotWritableError{Dir: `C:\Program Files\hsulab`, Err: fs.ErrPermission}
	for goos, want := range map[string]string{"windows": "Run as administrator", "linux": "sudo " + selfPath() + " update", "darwin": "sudo " + selfPath() + " update"} {
		e := clierr.AsError(applyError(denied, goos))
		if e.Code != "update_not_writable" || !strings.Contains(e.Hint, want) || !strings.Contains(e.Message, denied.Dir) {
			t.Errorf("%s: %+v", goos, e)
		}
		if strings.Contains(e.Message, "permission denied") {
			t.Errorf("%s: raw OS error in the message: %q", goos, e.Message)
		}
	}
	// sudo is given the full path: its secure_path rarely has the folder hsulab is in.
	if !filepath.IsAbs(selfPath()) {
		t.Errorf("selfPath %q is not absolute", selfPath())
	}
	if e := clierr.AsError(applyError(errors.New("checksum mismatch"), "windows")); e.Code != "update_failed" {
		t.Errorf("other failures: %+v", e)
	}
}
