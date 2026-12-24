package authcmd

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

func TestEnsureSignedInUsesTheStoredSignIn(t *testing.T) {
	s, _, _, _ := iostreams.Test()
	called := false
	if err := ensureSignedInWith(s, true, func() error { called = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("a usable sign-in must not open the browser")
	}
}

func TestEnsureSignedInOpensTheBrowserWhenNotSignedIn(t *testing.T) {
	s, _, _, errOut := iostreams.Test()
	called := false
	if err := ensureSignedInWith(s, false, func() error { called = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if !called || !strings.Contains(errOut.String(), "尚未登入") {
		t.Fatalf("login called %v, status %q", called, errOut.String())
	}
}

func TestEnsureSignedInReportsLoginFailure(t *testing.T) {
	s, _, _, _ := iostreams.Test()
	boom := errors.New("denied")
	if err := ensureSignedInWith(s, false, func() error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
}

// A step that needs a sign-in must not open a browser and wait when no person is there.
func TestEnsureSignedInFailsAtOnceWithoutATerminal(t *testing.T) {
	env := cmdtest.New(t, http.NotFoundHandler(), nil)
	manager, err := env.Factory.Auth()
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Store.Delete(manager.Portal); err != nil {
		t.Fatal(err)
	}
	env.Factory.Browser = func(string) error { t.Error("opened the browser"); return nil }
	if err := EnsureSignedIn(t.Context(), env.Factory); !errors.Is(err, clierr.ErrNotLoggedIn) {
		t.Fatalf("got %v", err)
	}
}
