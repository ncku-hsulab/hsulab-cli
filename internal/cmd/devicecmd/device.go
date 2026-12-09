// Package devicecmd implements `hsulab device`: adding this computer, or another computer, to the person's signed
// devices with a pending link request (PK-1). The link is always a device link the signer checks before signing.
package devicecmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
)

// pollInterval is how often `device link` asks Connect whether the request was linked. Tests shorten it.
var pollInterval = 2 * time.Second

// linkWindow is how long `device link` waits before it gives up; a request expires after 10 minutes.
var linkWindow = 10 * time.Minute

// NewCmd returns `hsulab device` without a sign-in hook: the commands then need an existing sign-in.
func NewCmd(f *cmdutil.Factory) *cobra.Command { return NewCmdWithSession(f, Session{}) }

// NewCmdWithSession returns `hsulab device`. The session lets the commands sign in and start or link the
// device chain themselves, so a person never has to run a setup command first.
func NewCmdWithSession(f *cmdutil.Factory, s Session) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "device",
		Short: "Authorize computers to manage your Connect machines",
		Long: `Let this computer, or another one, manage your HsuLab Connect machines
(讓這台電腦也能管理你的 Connect 機器).

Signing in only proves who you are. Your Connect machines accept only changes signed by
devices you approved, and the Portal can't approve on your behalf, so each computer is
authorized once: 1 · sign in to your account (登入帳號), 2 · authorize this computer (授權這台電腦).

"device link" authorizes this computer: it shows the words of this computer's key and a code,
and opens the approval page in the Portal, where your Passkey (or a computer you already
authorized) approves it. "device approve" approves another computer from this one, after you
compare the words on both screens.`,
	}
	cmd.AddCommand(newLinkCmd(f, s), newApproveCmd(f, s), newResetCmd(f, s))
	return cmd
}

func newLinkCmd(f *cmdutil.Factory, s Session) *cobra.Command {
	var deviceName string
	var noBrowser bool
	cmd := &cobra.Command{
		Use:   "link",
		Short: "Authorize this computer to manage your Connect machines",
		Long: `Authorize this computer in two steps: 1 · sign in to your account (登入帳號) when needed,
2 · authorize this computer (授權這台電腦). It shows the words of this computer's key and a code,
opens the approval page in the Portal and waits until you approve with your Passkey or a
computer you already authorized.

Signing in only proves who you are; your Connect machines accept only changes signed by devices
you approved, and the Portal can't approve on your behalf. Each computer does this once.`,
		Example: "  hsulab device link\n  hsulab device link --no-browser",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if deviceName == "" {
				deviceName, _ = os.Hostname()
			}
			return EnsureChain(cmd.Context(), f, s, sanitize(deviceName), noBrowser)
		},
	}
	cmd.Flags().StringVar(&deviceName, "device-name", "", "name shown in your signed devices (default: this host name)")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "print the signing link instead of opening a browser")
	return cmd
}

func newApproveCmd(f *cmdutil.Factory, s Session) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "approve <code>",
		Short: "Approve a pending device from this computer",
		Long: `Approve a device that asked for a code: a computer that ran "hsulab device link", or a passkey you are
adding in the Portal (Security › Signing devices). This computer must already be in your signed devices. The words
and the name are shown first, and you confirm before anything is signed.`,
		Example: "  hsulab device approve ABCDE-FGHJK",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			host, _ := os.Hostname()
			if err := EnsureChain(cmd.Context(), f, s, sanitize(host), false); err != nil {
				return err
			}
			return runApprove(cmd.Context(), f, args[0], yes)
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "approve without asking (the words are still printed)")
	return cmd
}

// connect calls Connect with a token from the Portal. Problems come back as clierr errors with Connect's code.
type connect struct {
	f      *cmdutil.Factory
	tokens *connectapi.Tokens
}

func newConnect(f *cmdutil.Factory) *connect {
	return &connect{f: f, tokens: connectapi.NewTokens(f.Portal)}
}

func (c *connect) do(ctx context.Context, method, path string, body, out any) error {
	token, err := c.tokens.Token(ctx)
	if err != nil {
		return err
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, connectapi.ServerURL()+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.f.HTTP().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var problem struct {
			Code   string `json:"code"`
			Title  string `json:"title"`
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(raw, &problem)
		if resp.StatusCode == http.StatusTooManyRequests {
			// Code lookups allow 10 misses a minute (PROTOCOL.md 12.21 F10): one short line.
			return &clierr.Error{Exit: clierr.ExitRateLimited, Code: problem.Code, Message: msg.T("too_many_tries")}
		}
		text := problem.Title
		if text == "" {
			text = msg.T("connect_http", resp.StatusCode)
		}
		if problem.Detail != "" {
			text += ": " + problem.Detail
		}
		return &clierr.Error{Exit: clierr.ExitError, Code: problem.Code, Message: text}
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// pendingCreated is the answer of POST /device-keys/pending.
type pendingCreated struct {
	Code      string    `json:"code"`
	Words     []string  `json:"words"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// pendingStatus is the answer of GET /device-link-requests/{code}. The draft is present while the request is pending.
type pendingStatus struct {
	Code      string    `json:"code"`
	Kind      string    `json:"kind"`
	Label     string    `json:"label"`
	Words     []string  `json:"words"`
	PublicKey string    `json:"publicKey"`
	Status    string    `json:"status"`
	ExpiresAt time.Time `json:"expiresAt"`
	Draft     *struct {
		UserID     string `json:"userId"`
		ChainSeq   uint64 `json:"chainSeq"`
		PrevHash   string `json:"prevHash"`
		EmptyChain bool   `json:"emptyChain"`
		Payload    string `json:"payload"`
	} `json:"draft"`
}

// RunLink creates a pending link for this computer's key, shows its six words, opens the signing page
// (or prints it) and waits until the link is signed, expires, or the person cancels with Ctrl-C.
func RunLink(ctx context.Context, f *cmdutil.Factory, deviceName string, noBrowser bool) error {
	return runLink(ctx, f, deviceName, noBrowser, false)
}

// runLink is RunLink. handOff means the browser that just approved this sign-in continues to the signing page by
// itself (Portal sends it there with this computer's key), so no second tab is opened; the link is printed in case.
func runLink(ctx context.Context, f *cmdutil.Factory, deviceName string, noBrowser, handOff bool) error {
	portal, key, err := loadKey(f)
	if err != nil {
		return err
	}
	if deviceName == "" {
		deviceName, _ = os.Hostname()
	}
	deviceName = sanitize(deviceName)
	pub := key.Ed25519Public()
	c := newConnect(f)
	var created pendingCreated
	if err := c.do(ctx, http.MethodPost, "/device-keys/pending", map[string]string{
		"publicKey": policy.EncodeBase64URL(pub),
		"noiseKey":  policy.EncodeBase64URL(key.X25519Public()),
		"label":     deviceName,
	}, &created); err != nil {
		return err
	}
	if !sameWords(created.Words, pub) {
		return errors.New(msg.T("words_mismatch_local"))
	}
	streams := f.IOStreams
	cmdutil.Status(streams, "%s", msg.T("link_confirm_words", strings.Join(created.Words, " "), created.Code))
	url := portal + "/security/devices/link/" + created.Code
	switch {
	case handOff:
		cmdutil.Status(streams, "%s", msg.T("link_continue_browser", url))
	case noBrowser || f.Browser(url) != nil:
		cmdutil.Status(streams, "%s", msg.T("link_open_manually", url))
	default:
		cmdutil.Status(streams, "%s", msg.T("link_opened", url))
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, linkWindow)
	defer cancel()
	for {
		var st pendingStatus
		if err := c.do(ctx, http.MethodGet, "/device-link-requests/"+created.Code, nil, &st); err != nil {
			return err
		}
		switch st.Status {
		case "LINKED":
			cmdutil.Status(streams, "%s", msg.T("link_done"))
			return nil
		case "EXPIRED":
			return &clierr.Error{Exit: clierr.ExitError, Code: "request_expired", Message: msg.T("code_expired_not_added"), Hint: msg.T("run_again")}
		}
		select {
		case <-parent.Done():
			return &clierr.Error{Exit: clierr.ExitCanceled, Code: "canceled", Message: msg.T("canceled_not_linked")}
		case <-ctx.Done():
			return &clierr.Error{Exit: clierr.ExitError, Code: linkTimeoutCode, Message: msg.T("link_timeout"), Hint: msg.T("run_again")}
		case <-time.After(pollInterval):
		}
	}
}

func runApprove(ctx context.Context, f *cmdutil.Factory, rawCode string, yes bool) error {
	_, key, err := loadKey(f)
	if err != nil {
		return err
	}
	code := strings.ToUpper(strings.ReplaceAll(rawCode, "-", ""))
	c := newConnect(f)
	var st pendingStatus
	if err := c.do(ctx, http.MethodGet, "/device-link-requests/"+code, nil, &st); err != nil {
		return err
	}
	if st.Status != "PENDING" {
		return &clierr.Error{Exit: clierr.ExitError, Code: "request_" + strings.ToLower(st.Status), Message: msg.T("request_status", strings.ToLower(st.Status))}
	}
	pub, err := policy.DecodeBase64URL(st.PublicKey)
	if err != nil || !sameWords(st.Words, pub) {
		return errors.New(msg.T("words_mismatch_request"))
	}
	if st.Draft == nil || st.Draft.EmptyChain {
		return &clierr.Error{
			Exit: clierr.ExitError, Code: "passkey_root_required",
			Message: msg.T("passkey_needed"),
			Hint:    msg.T("passkey_needed_hint"),
		}
	}
	raw, err := policy.DecodeBase64URL(st.Draft.Payload)
	if err != nil {
		return fmt.Errorf("%s: %w", msg.T("read_draft"), err)
	}
	var link policy.DeviceLink
	if err := json.Unmarshal(raw, &link); err != nil {
		return fmt.Errorf("%s: %w", msg.T("read_draft"), err)
	}
	if canonical, err := jcs.Canonicalize(raw); err != nil || !bytes.Equal(canonical, raw) {
		return errors.New(msg.T("draft_malformed"))
	}
	if link.NewKey.PublicKey != st.PublicKey || link.Label != st.Label || link.UserID == "" {
		return errors.New(msg.T("draft_mismatch"))
	}
	// A passkey request adds a WebAuthn key with no Noise key; a computer adds an Ed25519 key with one. The draft must
	// add the kind of key the request is for, so a passkey request can never smuggle in a computer key or the reverse.
	passkey := st.Kind == "PASSKEY"
	if passkey != (link.NewKey.Type == policy.KeyTypeWebAuthn) || passkey != (link.NoiseKey == "") {
		return errors.New(msg.T("draft_mismatch"))
	}
	streams := f.IOStreams
	summary, question := "approve_summary", "approve_question"
	if passkey {
		summary, question = "approve_summary_passkey", "approve_question_passkey"
	}
	cmdutil.Status(streams, "%s", msg.T(summary, st.Label, strings.Join(st.Words, " "), link.ChainSeq))
	if err := cmdutil.Confirm(streams, yes, msg.T(question, st.Label)); err != nil {
		return err
	}
	env, err := key.Sign(link)
	if err != nil {
		return err
	}
	if env.Payload != st.Draft.Payload {
		return errors.New(msg.T("signed_differs"))
	}
	if err := c.do(ctx, http.MethodPost, "/device-keys/pending/"+code+"/link", map[string]any{"link": env}, nil); err != nil {
		return err
	}
	cmdutil.Status(streams, "%s", msg.T("approved", st.Label))
	return nil
}

// loadKey returns the Portal and this computer's device key.
func loadKey(f *cmdutil.Factory) (portalURL string, key *devicekey.Key, err error) {
	mgr, err := f.Auth()
	if err != nil {
		return "", nil, err
	}
	key, err = devicekey.Load(mgr.Portal)
	if err != nil {
		return "", nil, fmt.Errorf("%s: %w", msg.T("prepare_key"), err)
	}
	return mgr.Portal, key, nil
}

// sameWords reports whether words is the fingerprint of pub, so that both screens show the same six words.
func sameWords(words []string, pub []byte) bool {
	want := wordlist.Fingerprint(pub)
	if len(words) != len(want) {
		return false
	}
	for i := range words {
		if words[i] != want[i] {
			return false
		}
	}
	return true
}

// sanitize drops control characters and limits the name to 64 characters.
func sanitize(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	cleaned := strings.TrimSpace(b.String())
	if runes := []rune(cleaned); len(runes) > 64 {
		cleaned = string(runes[:64])
	}
	return cleaned
}
