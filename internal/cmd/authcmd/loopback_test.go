package authcmd

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/auth"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

// A browser sign-in that cannot open a local port points to the device-code sign-in instead of a socket error.
func TestBrowserLoginErrorSuggestsDeviceSignIn(t *testing.T) {
	defer i18n.Set(i18n.English)()
	err := browserLoginError(fmt.Errorf("%w: %w", auth.ErrLoopbackUnavailable, errors.New("bind: An attempt was made to access a socket in a way forbidden by its access permissions.")))
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Code != "loopback_unavailable" || !strings.Contains(ce.Hint, "hsulab auth login --device") {
		t.Fatalf("got %#v", err)
	}
	if strings.Contains(ce.Message, "forbidden") {
		t.Fatalf("raw socket error in the message: %q", ce.Message)
	}
	other := errors.New("boom")
	if got := browserLoginError(other); !errors.Is(got, other) {
		t.Fatalf("other errors pass through, got %v", got)
	}
}
