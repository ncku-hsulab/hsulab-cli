package devicecmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// Session lets the device commands sign in when the person is not signed in, and sign in again
// when Connect asks for a recent identity check. The auth package supplies both.
type Session struct {
	// NeedsSignIn reports whether Ensure will sign in (step 1 still to do); nil means it is done.
	NeedsSignIn func(ctx context.Context) (bool, error)
	Ensure      func(ctx context.Context) error // signs in when there is no usable sign-in
	Login       func(ctx context.Context) error // runs the browser sign-in again
	// HandOff is set right after a browser sign-in that sent this computer's key (connect_key): the page that
	// approved the sign-in goes on to the signing page for this computer, so the link opens no second tab.
	HandOff bool
}

// chainStep says what makes this computer's key part of the person's device chain.
type chainStep int

const (
	chainReady    chainStep = iota // this computer's key is already in the chain
	chainLink                      // a pending link, signed in the browser (passkey or another signed device)
	chainFirstUse                  // no passkey and no chain yet: this computer's key starts the chain
)

// containsKey reports whether key is one of the chain's public keys.
func containsKey(keys []string, key string) bool {
	for _, k := range keys {
		if k == key {
			return true
		}
	}
	return false
}

// decideChainStep picks the step from the public keys in the chain (base64url), this computer's public
// key, and whether the account has a passkey. A passkey-only account starts its chain in the browser.
func decideChainStep(chainKeys []string, mine string, hasPasskey bool) chainStep {
	for _, k := range chainKeys {
		if k == mine {
			return chainReady
		}
	}
	if len(chainKeys) > 0 || hasPasskey {
		return chainLink
	}
	return chainFirstUse
}

// chainEnv is what EnsureChain needs from Connect, the Portal and the browser.
type chainEnv interface {
	chainKeys(ctx context.Context) ([]string, error)
	hasPasskey(ctx context.Context) (bool, error)
	link(ctx context.Context) error
	firstUse(ctx context.Context) error
	login(ctx context.Context) error
}

// ensureChainWith performs the step that decideChainStep chooses. A "recent sign-in" refusal from the
// first use runs the browser sign-in once more and tries again.
func ensureChainWith(ctx context.Context, env chainEnv, mine string, streams *iostreams.IOStreams) error {
	keys, err := env.chainKeys(ctx)
	if err != nil {
		return err
	}
	hasPasskey := false
	if len(keys) == 0 {
		// The pending link works for a passkey account and for any other signed device, so when the passkey list
		// cannot be read, the link is the safe path: it is taken as if the account had a passkey.
		passkey, passkeyErr := env.hasPasskey(ctx)
		hasPasskey = passkey || passkeyErr != nil
	}
	step := decideChainStep(keys, mine, hasPasskey)
	if step == chainReady {
		return nil
	}
	showAuthorizeStep(streams)
	if step == chainLink {
		if len(keys) == 0 {
			cmdutil.Status(streams, "%s", msg.T("chain_link_passkey"))
		} else {
			cmdutil.Status(streams, "%s", msg.T("chain_link_other"))
		}
		return env.link(ctx)
	}
	err = env.firstUse(ctx)
	if isRefusal(err, "recent_verification_required") {
		cmdutil.Status(streams, "%s", msg.T("chain_relogin"))
		if err := env.login(ctx); err != nil {
			return err
		}
		err = env.firstUse(ctx)
	}
	if isRefusal(err, "device_chain_seq_mismatch") {
		// The chain moved on since it was read: an earlier run may already have linked this computer. That is
		// success when this key is in the chain now.
		if after, listErr := env.chainKeys(ctx); listErr == nil && containsKey(after, mine) {
			return nil
		}
	}
	if err != nil {
		return explainFirstUseError(err)
	}
	cmdutil.Status(streams, "%s", msg.T("chain_started"))
	return nil
}

// EnsureChain makes sure this computer's key can sign for the person's devices. It signs in first when
// needed, then starts the chain or runs the pending-link flow in the browser. label names this computer.
func EnsureChain(ctx context.Context, f *cmdutil.Factory, s Session, label string, noBrowser bool) error {
	if s.NeedsSignIn != nil {
		if needed, err := s.NeedsSignIn(ctx); err == nil && needed {
			showSignInStep(f.IOStreams)
		}
	}
	if s.Ensure != nil {
		if err := s.Ensure(ctx); err != nil {
			return err
		}
	}
	portal, key, err := loadKey(f)
	if err != nil {
		return err
	}
	pinned, err := key.Pinned()
	if err != nil {
		return err
	}
	env := &liveChain{f: f, portal: portal, label: label, noBrowser: noBrowser, handOff: s.HandOff, loginFn: s.Login}
	return ensureChainWith(ctx, env, policy.EncodeBase64URL(pinned.Public), f.IOStreams)
}

// liveChain is chainEnv against the real Connect and Portal.
type liveChain struct {
	f         *cmdutil.Factory
	portal    string
	label     string
	noBrowser bool
	handOff   bool
	loginFn   func(ctx context.Context) error
}

func (c *liveChain) chainKeys(ctx context.Context) ([]string, error) {
	client, err := connectapi.NewAuthorizedClient(c.f.HTTP(), connectapi.NewTokens(c.f.Portal))
	if err != nil {
		return nil, err
	}
	list, err := client.ListDeviceKeysWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if list.JSON200 == nil {
		return nil, errors.New(msg.T("chain_unreadable", list.StatusCode()))
	}
	keys := make([]string, 0, len(list.JSON200.Items))
	for _, item := range list.JSON200.Items {
		keys = append(keys, item.PublicKey)
	}
	return keys, nil
}

func (c *liveChain) hasPasskey(ctx context.Context) (bool, error) {
	passkeys, err := listPasskeys(ctx, c.f)
	if err != nil {
		return false, fmt.Errorf("%s: %w", msg.T("read_passkeys"), err)
	}
	return len(passkeys) > 0, nil
}

// linkTimeoutCode is the error RunLink gives when no one signed the code within its window.
const linkTimeoutCode = "link_timeout"

// link runs the pending link. When the code times out or expires, the person is asked whether to make a new one
// (never silently). Without a terminal the error is returned as it is.
func (c *liveChain) link(ctx context.Context) error {
	for {
		err := runLink(ctx, c.f, c.label, c.noBrowser, c.handOff)
		// A new code after a timeout is opened in a new tab: the browser has left the sign-in page by then.
		c.handOff = false
		again, decideErr := decideRelink(ctx, c.f.IOStreams, err)
		if decideErr != nil || !again {
			return decideErr
		}
	}
}

// decideRelink says whether to run the pending link again after err. A timeout or an expired code asks on a
// terminal, and says so when there is none.
func decideRelink(ctx context.Context, streams *iostreams.IOStreams, err error) (bool, error) {
	var ce *clierr.Error
	if err == nil || !errors.As(err, &ce) || (ce.Code != linkTimeoutCode && ce.Code != "request_expired") {
		return false, err
	}
	if !streams.CanPrompt() {
		return false, err
	}
	cmdutil.Status(streams, "%s", msg.T("code_expired_status"))
	again, askErr := cmdutil.Ask(ctx, streams, msg.T("new_code_question"), true)
	if askErr != nil {
		return false, askErr
	}
	if !again {
		return false, &clierr.Error{Exit: clierr.ExitCanceled, Code: "canceled", Message: msg.T("canceled_not_linked")}
	}
	return true, nil
}

func (c *liveChain) firstUse(ctx context.Context) error {
	key, err := devicekey.Load(c.portal)
	if err != nil {
		return fmt.Errorf("%s: %w", msg.T("prepare_key"), err)
	}
	return registerChainRoot(ctx, c.f, key, c.label)
}

func (c *liveChain) login(ctx context.Context) error {
	if c.loginFn == nil {
		return nil
	}
	return c.loginFn(ctx)
}

// passkeyItem is one passkey of the signed-in person, from GET /api/v1/me/passkeys.
type passkeyItem struct {
	CredentialID string `json:"credentialId"`
	PublicKey    string `json:"publicKey"`
}

// listPasskeys returns the signed-in person's own passkeys from the Portal.
func listPasskeys(ctx context.Context, f *cmdutil.Factory) ([]passkeyItem, error) {
	portal, err := f.Portal()
	if err != nil {
		return nil, err
	}
	var out []passkeyItem
	if err := portal.Do(ctx, api.Request{Method: http.MethodGet, Path: "/api/v1/me/passkeys"}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// rootRefused is a refusal Connect gave for the first chain link, with its stable code.
type rootRefused struct {
	Code string
}

func (e *rootRefused) Error() string { return msg.T("root_refused", e.Code) }

func isRefusal(err error, code string) bool {
	var refused *rootRefused
	return errors.As(err, &refused) && refused.Code == code
}

// registerChainRoot starts the chain with this computer's key (only for accounts without a passkey).
// Connect records it under the sign-in's fresh auth_time.
func registerChainRoot(ctx context.Context, f *cmdutil.Factory, key *devicekey.Key, label string) error {
	client, err := connectapi.NewAuthorizedClient(f.HTTP(), connectapi.NewTokens(f.Portal))
	if err != nil {
		return err
	}
	list, err := client.ListDeviceKeysWithResponse(ctx)
	if err != nil {
		return err
	}
	if list.JSON200 == nil {
		return errors.New(msg.T("chain_unreadable", list.StatusCode()))
	}
	pinned, err := key.Pinned()
	if err != nil {
		return err
	}
	link := policy.DeviceLink{
		Type:     policy.TypeDeviceLink,
		UserID:   list.JSON200.UserId.String(),
		ChainSeq: 0,
		NewKey:   pinned.Ref(label),
		NoiseKey: policy.EncodeBase64URL(key.X25519Public()),
		Label:    label,
	}
	env, err := key.Sign(link)
	if err != nil {
		return err
	}
	// Envelope has the same JSON shape in the policy package and in the generated client.
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	var envelope connectapi.Envelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return err
	}
	pub := policy.EncodeBase64URL(key.Ed25519Public())
	body, err := connectapi.DeviceKeyBody(connectapi.CreateDeviceKeyRequest{
		Kind: connectapi.CreateDeviceKeyRequestKindCLI, Label: label, Link: envelope, PublicKey: &pub,
	})
	if err != nil {
		return err
	}
	resp, err := client.CreateDeviceKeyWithResponse(ctx, body)
	if err != nil {
		return err
	}
	if resp.JSON201 != nil {
		return nil
	}
	var problem struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(resp.Body, &problem)
	return &rootRefused{Code: problem.Code}
}

// explainFirstUseError turns a refused first link into an error with the next step.
func explainFirstUseError(err error) error {
	if isRefusal(err, "recent_verification_required") {
		return &clierr.Error{Exit: clierr.ExitAuth, Code: "recent_verification_required", Message: msg.T("recent_login_needed"), Hint: msg.T("recent_login_hint"), Err: err}
	}
	if isRefusal(err, "passkey_root_required") {
		return &clierr.Error{Exit: clierr.ExitError, Code: "passkey_root_required", Message: msg.T("passkey_root"), Err: err}
	}
	return &clierr.Error{Exit: clierr.ExitError, Code: "chain_failed", Message: msg.T("chain_failed", err.Error()), Err: err}
}

// The two steps that let a computer manage the person's Connect machines: 1 · sign in (who you are),
// 2 · authorize this computer (Connect accepts only changes signed by approved devices). Each heading
// is shown once per run, however many times the bootstrap is entered (a sign-in runs it again inside).
var steps struct {
	sync.Mutex
	shown map[*iostreams.IOStreams]int // 1: lead and step 1 shown, 2: step 2 shown too
}

func stepState(streams *iostreams.IOStreams) int {
	if steps.shown == nil {
		steps.shown = map[*iostreams.IOStreams]int{}
	}
	return steps.shown[streams]
}

func showSignInStep(streams *iostreams.IOStreams) {
	steps.Lock()
	defer steps.Unlock()
	if stepState(streams) > 0 {
		return
	}
	cmdutil.Status(streams, "%s\n\n%s", msg.T("steps_lead"), msg.T("step_sign_in"))
	steps.shown[streams] = 1
}

func showAuthorizeStep(streams *iostreams.IOStreams) {
	steps.Lock()
	defer steps.Unlock()
	state := stepState(streams)
	if state >= 2 {
		return
	}
	if state == 0 {
		cmdutil.Status(streams, "%s\n\n%s", msg.T("steps_lead"), msg.T("step_sign_in_done"))
	} else {
		cmdutil.Status(streams, "%s", msg.T("step_sign_in_done"))
	}
	cmdutil.Status(streams, "%s\n%s\n", msg.T("step_authorize"), msg.T("steps_why"))
	steps.shown[streams] = 2
}
