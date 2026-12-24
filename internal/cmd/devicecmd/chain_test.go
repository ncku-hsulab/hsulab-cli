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

// fakeChain records which step EnsureChain took.
type fakeChain struct {
	keys       []string
	keysErr    error
	passkey    bool
	passkeyErr error
	calls      []string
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

func (f *fakeChain) needPasskey(context.Context) error {
	f.calls = append(f.calls, "needPasskey")
	return &clierr.Error{Exit: clierr.ExitError, Code: "passkey_root_required", Message: msg.T("passkey_root_needed")}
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
	if hasCall(env.calls, "link") || hasCall(env.calls, "needPasskey") {
		t.Fatalf("calls %v: a ready chain needs no link", env.calls)
	}
}

func TestEnsureChainWithoutThisComputerRunsPendingLink(t *testing.T) {
	env := &fakeChain{keys: []string{"other"}}
	if err := ensureChainWith(context.Background(), env, "mine", streamsForTest()); err != nil {
		t.Fatal(err)
	}
	if !hasCall(env.calls, "link") || hasCall(env.calls, "needPasskey") {
		t.Fatalf("calls %v: want the pending link only", env.calls)
	}
}

func TestEnsureChainEmptyWithPasskeyRunsPendingLink(t *testing.T) {
	env := &fakeChain{passkey: true}
	s := streamsForTest()
	if err := ensureChainWith(context.Background(), env, "mine", s); err != nil {
		t.Fatal(err)
	}
	if !hasCall(env.calls, "link") || hasCall(env.calls, "needPasskey") {
		t.Fatalf("calls %v: a passkey account must start in the browser", env.calls)
	}
}

func TestEnsureChainEmptyWithoutPasskeyAsksForAPasskeyFirst(t *testing.T) {
	env := &fakeChain{}
	err := ensureChainWith(context.Background(), env, "mine", streamsForTest())
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Code != "passkey_root_required" {
		t.Fatalf("got %v, want the passkey_root_required error", err)
	}
	if !hasCall(env.calls, "needPasskey") || hasCall(env.calls, "link") {
		t.Fatalf("calls %v: the CLI must not create the first root", env.calls)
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
	if !errors.As(err, &ce) || !strings.Contains(ce.Message, "Passkey") {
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
	if !hasCall(env.calls, "link") || hasCall(env.calls, "needPasskey") {
		t.Fatalf("calls %v: want the pending link, not a first-use root", env.calls)
	}
	if strings.Contains(errOut.String(), "http_404") {
		t.Errorf("the fallback must not print the lookup error: %q", errOut.String())
	}
}

func TestDecideRelinkAsksOnATerminal(t *testing.T) {
	timeout := &clierr.Error{Exit: clierr.ExitError, Code: linkTimeoutCode, Message: "10 分鐘內沒有完成核准"}
	t.Setenv("CI", "")
	t.Setenv("HSULAB_NO_TTY", "")
	streams, feed := iostreams.NewFeeder()
	defer feed.End()
	type result struct {
		again bool
		err   error
	}
	run := func() chan result {
		done := make(chan result, 1)
		go func() {
			again, err := decideRelink(context.Background(), streams, timeout)
			done <- result{again, err}
		}()
		return done
	}
	done := run()
	if err := feed.Answer("要重新產生代碼嗎？", "y"); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.err != nil || !r.again {
		t.Fatalf("yes must run the link again: %v, %v", r.again, r.err)
	}
	out := streams.ErrOut.(interface{ String() string }).String()
	if !strings.Contains(out, "代碼已過期，這台電腦沒有授權。") {
		t.Errorf("the expiry line must come first: %q", out)
	}
	done = run()
	if err := feed.Answer("要重新產生代碼嗎？", "n"); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.again || r.err == nil {
		t.Fatalf("no must stop: %v, %v", r.again, r.err)
	}
}

func TestDecideRelinkWithoutATerminalReturnsTheErrorOnce(t *testing.T) {
	timeout := &clierr.Error{Exit: clierr.ExitError, Code: linkTimeoutCode, Message: "10 分鐘內沒有完成核准"}
	s, _, _, _ := iostreams.Test() // no terminal: never loop, return the clear message
	again, err := decideRelink(context.Background(), s, timeout)
	if again || !errors.Is(err, timeout) {
		t.Fatalf("a timeout without a terminal must return the error: %v, %v", again, err)
	}
}

func TestDecideRelinkLeavesOtherErrorsAlone(t *testing.T) {
	other := errors.New("offline")
	if again, err := decideRelink(context.Background(), nil, other); again || !errors.Is(err, other) {
		t.Fatalf("got %v, %v", again, err)
	}
}

// A command that signs and has nobody to ask must not wait for an approval.
func TestUnattendedSignerNeedsAnAuthorizedComputer(t *testing.T) {
	env := &fakeChain{keys: []string{"mine"}}
	if err := checkChain(t.Context(), env, "mine"); err != nil {
		t.Fatal(err)
	}
	err := checkChain(t.Context(), env, "other")
	e := clierr.AsError(err)
	if err == nil || e.Code != "device_not_authorized" || e.Exit != clierr.ExitForbidden || !strings.Contains(e.Hint, "hsulab device link") {
		t.Fatalf("got %+v", e)
	}
	if hasCall(env.calls, "link") || hasCall(env.calls, "needPasskey") {
		t.Fatalf("started an approval: %v", env.calls)
	}
}
