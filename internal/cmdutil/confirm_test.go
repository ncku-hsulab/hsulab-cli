package cmdutil

import (
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// Without a terminal a confirmation fails at once, and the next step is the person's answer, not --yes alone.
func TestConfirmWithoutATerminal(t *testing.T) {
	defer i18n.Set(i18n.English)()
	streams, _, _, _ := iostreams.Test()
	e := clierr.AsError(Confirm(streams, false, "Delete wiki?"))
	if e.Exit != clierr.ExitUsage || e.Code != "usage" || !strings.Contains(e.Message, "Delete wiki?") || !strings.Contains(e.Hint, "after they agree") {
		t.Fatalf("got %+v", e)
	}
	if err := Confirm(streams, true, "Delete wiki?"); err != nil {
		t.Fatal(err)
	}
}
