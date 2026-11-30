package devicecmd

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

func TestDecideChainStep(t *testing.T) {
	cases := []struct {
		name    string
		keys    []string
		passkey bool
		want    chainStep
	}{
		{"this computer already in the chain", []string{"other", "mine"}, false, chainReady},
		{"chain without this computer", []string{"other"}, false, chainLink},
		{"empty chain and a passkey", nil, true, chainLink},
		{"empty chain and no passkey", nil, false, chainFirstUse},
	}
	for _, c := range cases {
		if got := decideChainStep(c.keys, "mine", c.passkey); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// fakeChain records which step EnsureChain took. refusals are returned by firstUse in order; nil means success.
type fakeChain struct {
	keys       []string
	keysErr    error
	passkey    bool
	passkeyErr error
	refusals   []error
	calls      []string
	firstUses  int
}

func (f *fakeChain) chainKeys(context.Context) ([]string, error) {
	f.calls = append(f.calls, "keys")
	return f.keys, f.keysErr
}

func (f *fakeChain) hasPasskey(context.Context) (bool, error) {
	f.calls = append(f.calls, "passkey")
	return f.passkey, f.passkeyErr
}

func (f *fakeChain) link(context.Context) error {
	f.calls = append(f.calls, "link")
	return nil
}

func (f *fakeChain) firstUse(context.Context) error {
	f.calls = append(f.calls, "firstUse")
	i := f.firstUses
	f.firstUses++
	if i < len(f.refusals) {
		return f.refusals[i]
	}
	return nil
}

func (f *fakeChain) login(context.Context) error {
	f.calls = append(f.calls, "login")
	return nil
}

func streamsForTest() *iostreams.IOStreams {
	s, _, _, _ := iostreams.Test()
	return s
}

func hasCall(calls []string, name string) bool {
	for _, c := range calls {
		if c == name {
			return true
		}
	}
	return false
}

func TestEnsureChainReadyDoesNothing(t *testing.T) {
	env := &fakeChain{keys: []string{"mine"}}
	if err := ensureChainWith(context.Background(), env, "mine", streamsForTest()); err != nil {
		t.Fatal(err)
	}
	if hasCall(env.calls, "link") || hasCall(env.calls, "firstUse") {
		t.Fatalf("calls %v: a ready chain needs no link", env.calls)
	}
}

func TestEnsureChainWithoutThisComputerRunsPendingLink(t *testing.T) {
	env := &fakeChain{keys: []string{"other"}}
	if err := ensureChainWith(context.Background(), env, "mine", streamsForTest()); err != nil {
		t.Fatal(err)
	}
	if !hasCall(env.calls, "link") || hasCall(env.calls, "firstUse") {
		t.Fatalf("calls %v: want the pending link only", env.calls)
	}
}

func TestEnsureChainEmptyWithPasskeyRunsPendingLink(t *testing.T) {
	env := &fakeChain{passkey: true}
	s := streamsForTest()
	if err := ensureChainWith(context.Background(), env, "mine", s); err != nil {
		t.Fatal(err)
	}
	if !hasCall(env.calls, "link") || hasCall(env.calls, "firstUse") {
		t.Fatalf("calls %v: a passkey account must start in the browser", env.calls)
	}
}

func TestEnsureChainEmptyWithoutPasskeyStartsWithThisComputer(t *testing.T) {
	env := &fakeChain{}
	s := streamsForTest()
	if err := ensureChainWith(context.Background(), env, "mine", s); err != nil {
		t.Fatal(err)
	}
	if !hasCall(env.calls, "firstUse") || hasCall(env.calls, "link") {
		t.Fatalf("calls %v: want the first-use root", env.calls)
	}
}

func TestEnsureChainRecentSignInRefusalSignsInAgainOnce(t *testing.T) {
	env := &fakeChain{refusals: []error{&rootRefused{Code: "recent_verification_required"}}}
	s, _, _, errOut := iostreams.Test()
	if err := ensureChainWith(context.Background(), env, "mine", s); err != nil {
		t.Fatal(err)
	}
	if !hasCall(env.calls, "login") || env.firstUses != 2 {
		t.Fatalf("calls %v, firstUses %d: want one login and a retry", env.calls, env.firstUses)
	}
	if !strings.Contains(errOut.String(), "重新登入") {
		t.Errorf("status %q should say why the sign-in runs again", errOut.String())
	}
}

func TestEnsureChainRecentSignInRefusalTwiceIsAZhError(t *testing.T) {
	refusal := &rootRefused{Code: "recent_verification_required"}
	env := &fakeChain{refusals: []error{refusal, refusal}}
	err := ensureChainWith(context.Background(), env, "mine", streamsForTest())
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Code != "recent_verification_required" || !strings.Contains(ce.Message, "登入不夠新") {
		t.Fatalf("got %v, want a zh-Hant recent-sign-in error", err)
	}
}

func TestEnsureChainPropagatesListErrors(t *testing.T) {
	boom := errors.New("offline")
	env := &fakeChain{keysErr: boom}
	if err := ensureChainWith(context.Background(), env, "mine", streamsForTest()); !errors.Is(err, boom) {
		t.Fatalf("got %v, want the list error", err)
	}
}

func TestExplainFirstUseErrorNamesThePasskeyRule(t *testing.T) {
	err := explainFirstUseError(&rootRefused{Code: "passkey_root_required"})
	var ce *clierr.Error
	if !errors.As(err, &ce) || !strings.Contains(ce.Message, "passkey") {
		t.Fatalf("got %v", err)
	}
}

func TestEnsureChainUnreadablePasskeyListUsesThePendingLink(t *testing.T) {
	// /me/passkeys unavailable (404 on a stand-in Portal, or a network error): the chain is empty, so the
	// pending link is used. It works for a passkey account and for another signed device alike.
	env := &fakeChain{passkeyErr: errors.New("Portal GET /api/v1/me/passkeys: http_404")}
	s, _, _, errOut := iostreams.Test()
	if err := ensureChainWith(context.Background(), env, "mine", s); err != nil {
		t.Fatalf("an unreadable passkey list must not fail enrollment: %v", err)
	}
	if !hasCall(env.calls, "link") || hasCall(env.calls, "firstUse") {
		t.Fatalf("calls %v: want the pending link, not a first-use root", env.calls)
	}
	if strings.Contains(errOut.String(), "http_404") {
		t.Errorf("the fallback must not print the lookup error: %q", errOut.String())
	}
}
