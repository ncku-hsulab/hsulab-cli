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

// NewCmd returns `hsulab device`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "device",
		Short: "Add a computer to your signed devices",
		Long: `Add this computer, or another one, to your signed devices.

An account with a passkey starts its device chain with the passkey. "device link" asks for a code,
shows the words of this computer's key, and opens the signing page in the Portal, where a passkey
signs the link. "device approve" does the same from a computer that is already signed in, after you
compare the words on both screens.`,
	}
	cmd.AddCommand(newLinkCmd(f), newApproveCmd(f))
	return cmd
}

func newLinkCmd(f *cmdutil.Factory) *cobra.Command {
	var deviceName string
	var noBrowser bool
	cmd := &cobra.Command{
		Use:   "link",
		Short: "Add this computer to your signed devices from the Portal",
		Long: `Create a pending link for this computer's key, show its words and code, open the signing page in the
Portal, and wait until the link is signed. The page asks your passkey to sign once.`,
		Example: "  hsulab device link\n  hsulab device link --no-browser",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runLink(cmd.Context(), f, deviceName, noBrowser)
		},
	}
	cmd.Flags().StringVar(&deviceName, "device-name", "", "name shown in your signed devices (default: this host name)")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "print the signing link instead of opening a browser")
	return cmd
}

func newApproveCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "approve <code>",
		Short: "Approve a pending device from this computer",
		Long: `Approve a device that asked for a code with "hsulab device link". This computer must already be in your
signed devices. The words and the name are shown first, and you confirm before anything is signed.`,
		Example: "  hsulab device approve ABCD-EFGH",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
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
		msg := problem.Title
		if msg == "" {
			msg = fmt.Sprintf("Connect answered HTTP %d", resp.StatusCode)
		}
		if problem.Detail != "" {
			msg += ": " + problem.Detail
		}
		return &clierr.Error{Exit: clierr.ExitError, Code: problem.Code, Message: msg}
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

func runLink(ctx context.Context, f *cmdutil.Factory, deviceName string, noBrowser bool) error {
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
		return errors.New("connect returned words that do not match this computer key")
	}
	streams := f.IOStreams
	cmdutil.Status(streams, "Words: %s\nCode: %s (expires in 10 minutes)", strings.Join(created.Words, " "), created.Code)
	url := portal + "/security/signing/link/" + created.Code
	if noBrowser || f.Browser(url) != nil {
		cmdutil.Status(streams, "Open this link and check that the words match:\n\n  %s\n\nWaiting for the link to be signed…", url)
	} else {
		cmdutil.Status(streams, "Opened the signing page. Check that it shows these words, then sign with your passkey.\nIf nothing happened, open:\n\n  %s\n\nWaiting for the link to be signed…", url)
	}
	ctx, cancel := context.WithTimeout(ctx, linkWindow)
	defer cancel()
	for {
		var st pendingStatus
		if err := c.do(ctx, http.MethodGet, "/device-link-requests/"+created.Code, nil, &st); err != nil {
			return err
		}
		switch st.Status {
		case "LINKED":
			cmdutil.Status(streams, "Added this computer to your signed devices.")
			return nil
		case "EXPIRED":
			return &clierr.Error{Exit: clierr.ExitError, Code: "request_expired", Message: "the code expired before it was signed", Hint: "run `hsulab device link` again"}
		}
		select {
		case <-ctx.Done():
			return &clierr.Error{Exit: clierr.ExitError, Code: "request_expired", Message: "the link was not signed in time", Hint: "run `hsulab device link` again"}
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
		return &clierr.Error{Exit: clierr.ExitError, Code: "request_" + strings.ToLower(st.Status), Message: "this code is " + strings.ToLower(st.Status)}
	}
	pub, err := policy.DecodeBase64URL(st.PublicKey)
	if err != nil || !sameWords(st.Words, pub) {
		return errors.New("the words from Connect do not match the key of this request")
	}
	if st.Draft == nil || st.Draft.EmptyChain {
		return &clierr.Error{
			Exit: clierr.ExitError, Code: "passkey_root_required",
			Message: "this account's chain has no CLI key yet, so the request must be linked with a passkey",
			Hint:    "run `hsulab device link` on the new computer, and sign with your passkey on the page",
		}
	}
	raw, err := policy.DecodeBase64URL(st.Draft.Payload)
	if err != nil {
		return fmt.Errorf("read the draft: %w", err)
	}
	var link policy.DeviceLink
	if err := json.Unmarshal(raw, &link); err != nil {
		return fmt.Errorf("read the draft: %w", err)
	}
	if canonical, err := jcs.Canonicalize(raw); err != nil || !bytes.Equal(canonical, raw) {
		return errors.New("the draft is not canonical; refusing to sign it")
	}
	if link.NewKey.PublicKey != st.PublicKey || link.Label != st.Label || link.UserID == "" {
		return errors.New("the draft does not name the key and label of this request; refusing to sign it")
	}
	streams := f.IOStreams
	cmdutil.Status(streams, "Device: %q\nWords: %s\nChain position: %d", st.Label, strings.Join(st.Words, " "), link.ChainSeq)
	if err := cmdutil.Confirm(streams, yes, fmt.Sprintf("Add %q to your signed devices?", st.Label)); err != nil {
		return err
	}
	env, err := key.Sign(link)
	if err != nil {
		return err
	}
	if env.Payload != st.Draft.Payload {
		return errors.New("the signed payload differs from the draft; refusing to send it")
	}
	if err := c.do(ctx, http.MethodPost, "/device-keys/pending/"+code+"/link", map[string]any{"link": env}, nil); err != nil {
		return err
	}
	cmdutil.Status(streams, "Approved. %q is in your signed devices.", st.Label)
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
		return "", nil, fmt.Errorf("prepare this computer's key: %w", err)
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
