package devicecmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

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
	Ensure func(ctx context.Context) error // signs in when there is no usable sign-in
	Login  func(ctx context.Context) error // runs the browser sign-in again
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
	switch decideChainStep(keys, mine, hasPasskey) {
	case chainReady:
		return nil
	case chainLink:
		if len(keys) == 0 {
			cmdutil.Status(streams, "你的帳號有 passkey，裝置鏈必須由 passkey 開始。正在開啟瀏覽器，請用 passkey 確認這台電腦。")
		} else {
			cmdutil.Status(streams, "這台電腦還不在你的裝置鏈中。正在開啟瀏覽器，請用 passkey 或其他已加入的裝置確認。")
		}
		return env.link(ctx)
	}
	err = env.firstUse(ctx)
	if isRefusal(err, "recent_verification_required") {
		cmdutil.Status(streams, "剛才的登入不夠新，無法開始裝置鏈。正在重新登入一次。")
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
	cmdutil.Status(streams, "已用這台電腦開始你的裝置鏈，Connect 已記錄。")
	return nil
}

// EnsureChain makes sure this computer's key can sign for the person's devices. It signs in first when
// needed, then starts the chain or runs the pending-link flow in the browser. label names this computer.
func EnsureChain(ctx context.Context, f *cmdutil.Factory, s Session, label string, noBrowser bool) error {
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
	env := &liveChain{f: f, portal: portal, label: label, noBrowser: noBrowser, loginFn: s.Login}
	return ensureChainWith(ctx, env, policy.EncodeBase64URL(pinned.Public), f.IOStreams)
}

// liveChain is chainEnv against the real Connect and Portal.
type liveChain struct {
	f         *cmdutil.Factory
	portal    string
	label     string
	noBrowser bool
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
		return nil, fmt.Errorf("無法讀取裝置鏈（Connect HTTP %d）", list.StatusCode())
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
		return false, fmt.Errorf("讀取你的 passkey: %w", err)
	}
	return len(passkeys) > 0, nil
}

// linkTimeoutCode is the error RunLink gives when no one signed the code within its window.
const linkTimeoutCode = "link_timeout"

// link runs the pending link. When the code times out or expires, the person is asked whether to make a new one
// (never silently). Without a terminal the error is returned as it is.
func (c *liveChain) link(ctx context.Context) error {
	for {
		err := RunLink(ctx, c.f, c.label, c.noBrowser)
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
	cmdutil.Status(streams, "代碼已過期，這台電腦沒有加入。")
	again, askErr := cmdutil.Ask(ctx, streams, "要重新產生代碼嗎？", true)
	if askErr != nil {
		return false, askErr
	}
	if !again {
		return false, &clierr.Error{Exit: clierr.ExitCanceled, Code: "canceled", Message: "已取消，這台電腦沒有加入你的裝置鏈"}
	}
	return true, nil
}

func (c *liveChain) firstUse(ctx context.Context) error {
	key, err := devicekey.Load(c.portal)
	if err != nil {
		return fmt.Errorf("準備這台電腦的金鑰: %w", err)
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

func (e *rootRefused) Error() string { return "Connect 拒絕開始裝置鏈（" + e.Code + "）" }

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
		return fmt.Errorf("無法讀取裝置鏈（Connect HTTP %d）", list.StatusCode())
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

// explainFirstUseError turns a refused first link into a zh-Hant error with the next step.
func explainFirstUseError(err error) error {
	if isRefusal(err, "recent_verification_required") {
		return &clierr.Error{Exit: clierr.ExitAuth, Code: "recent_verification_required", Message: "登入不夠新，無法開始裝置鏈", Hint: "執行 hsulab auth login 後再試一次", Err: err}
	}
	if isRefusal(err, "passkey_root_required") {
		return &clierr.Error{Exit: clierr.ExitError, Code: "passkey_root_required", Message: "你的帳號有 passkey，裝置鏈必須由 passkey 開始", Err: err}
	}
	return &clierr.Error{Exit: clierr.ExitError, Code: "chain_failed", Message: "無法開始你的裝置鏈: " + err.Error(), Err: err}
}
