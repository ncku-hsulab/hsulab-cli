package authcmd

import (
	"errors"
	"strings"
	"testing"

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
