// Package approvecmd implements `hsulab approve`: approving, from this computer, a signature that the person's
// browser asked for on a device that cannot sign (PROTOCOL.md 12.3.6). Connect never signs: this computer's
// device key signs the exact payload the request carries, after the person compares its words with the screen
// that asked.
package approvecmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/machinecmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// request is one signing request (GET /signing-requests/{id}).
type request struct {
	ID           string    `json:"id"`
	Payload      string    `json:"payload,omitempty"`
	DocumentKind string    `json:"documentKind"`
	MachineName  string    `json:"machineName,omitempty"`
	DeviceLabel  string    `json:"deviceLabel"`
	Status       string    `json:"status,omitempty"`
	CreatedAt    time.Time `json:"createdAt"`
	ExpiresAt    time.Time `json:"expiresAt"`
}

// NewCmd returns `hsulab approve`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	var yes, deny bool
	cmd := &cobra.Command{
		Use:   "approve [request-id]",
		Short: "Approve a signature your browser asked for",
		Long: `Approve, with this computer's device key, a change that your browser could not sign itself (for example
a lab computer with no Passkey). Without an ID it lists the open requests, or opens the only one. The request's
six words are shown first: compare them with the screen that asked, then confirm. --deny refuses it.`,
		Example: "  hsulab approve\n  hsulab approve 7d1f4c52",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c := newConnect(f)
			ctx := cmd.Context()
			var open struct {
				Items []request `json:"items"`
			}
			if err := c.do(ctx, http.MethodGet, "/signing-requests", nil, &open); err != nil {
				return err
			}
			id := ""
			if len(args) == 1 {
				id = matchID(open.Items, args[0])
			} else if len(open.Items) == 1 {
				id = open.Items[0].ID
			}
			if id == "" {
				if len(args) == 1 {
					return &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("not_found", args[0])}
				}
				return list(f, open.Items)
			}
			return decide(ctx, f, c, id, yes, deny)
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "approve without asking (the words are still printed)")
	cmd.Flags().BoolVar(&deny, "deny", false, "refuse the request instead")
	return cmd
}

// matchID finds a request by its full ID or a unique prefix.
func matchID(items []request, prefix string) string {
	found := ""
	for _, item := range items {
		if strings.HasPrefix(item.ID, strings.ToLower(prefix)) {
			if found != "" {
				return ""
			}
			found = item.ID
		}
	}
	return found
}

func list(f *cmdutil.Factory, items []request) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	if len(items) == 0 {
		cmdutil.Status(f.IOStreams, "%s", msg.T("none"))
	}
	return printer.Print(items, func(t *output.Table) {
		t.Header("ID", "FROM", "CHANGE", "MACHINE", "EXPIRES")
		for _, item := range items {
			t.Row(item.ID[:8], item.DeviceLabel, item.DocumentKind, item.MachineName, item.ExpiresAt.Local().Format("15:04"))
		}
	})
}

// decide shows the request and signs or refuses it.
func decide(ctx context.Context, f *cmdutil.Factory, c *connect, id string, yes, deny bool) error {
	var req request
	if err := c.do(ctx, http.MethodGet, "/signing-requests/"+id, nil, &req); err != nil {
		return err
	}
	if req.Status != "PENDING" {
		return &clierr.Error{Exit: clierr.ExitConflict, Code: "request_" + strings.ToLower(req.Status), Message: msg.T("not_pending", strings.ToLower(req.Status))}
	}
	streams := f.IOStreams
	if deny {
		if err := c.do(ctx, http.MethodPost, "/signing-requests/"+id+"/deny", map[string]any{}, nil); err != nil {
			return err
		}
		cmdutil.Status(streams, "%s", msg.T("denied"))
		return nil
	}
	payload, err := policy.DecodeBase64URL(req.Payload)
	if err != nil {
		return errors.New(msg.T("payload_malformed"))
	}
	if canonical, err := jcs.Canonicalize(payload); err != nil || !bytes.Equal(canonical, payload) {
		return errors.New(msg.T("payload_malformed"))
	}
	cmdutil.Status(streams, "%s", msg.T("summary", req.DeviceLabel, describe(payload, req), strings.Join(wordlist.Fingerprint(payload), " ")))
	if err := cmdutil.Confirm(streams, yes, msg.T("question")); err != nil {
		return err
	}
	mgr, err := f.Auth()
	if err != nil {
		return err
	}
	key, err := devicekey.Load(mgr.Portal)
	if err != nil {
		return err
	}
	pinned, err := key.Pinned()
	if err != nil {
		return err
	}
	client, err := connectapi.NewAuthorizedClient(f.HTTP(), connectapi.NewTokens(f.Portal))
	if err != nil {
		return err
	}
	_, proofs, err := machinecmd.SignerProof(ctx, client)
	if err != nil {
		return err
	}
	env, err := key.SignBytes(payload)
	if err != nil {
		return err
	}
	if env.KeyID != pinned.ID {
		return errors.New(msg.T("payload_malformed"))
	}
	if err := c.do(ctx, http.MethodPost, "/signing-requests/"+id+"/signature", map[string]any{"signature": env, "chains": proofs}, nil); err != nil {
		return err
	}
	cmdutil.Status(streams, "%s", msg.T("approved", req.DeviceLabel))
	return nil
}

// describe is one line about the document, read from the payload itself (never from the server's labels alone).
func describe(payload []byte, req request) string {
	var head struct {
		Type    string         `json:"type"`
		Version uint64         `json:"version"`
		Grants  []policy.Grant `json:"grants"`
	}
	if json.Unmarshal(payload, &head) != nil {
		return req.DocumentKind
	}
	if head.Type == policy.TypeMachinePolicy {
		ssh := 0
		for _, g := range head.Grants {
			for _, p := range g.Permissions {
				if p == policy.PermSSH {
					ssh++
				}
			}
		}
		return msg.T("policy_line", req.MachineName, head.Version, len(head.Grants), ssh)
	}
	return head.Type
}

// connect calls Connect with a Portal-issued token; problems become clierr errors with Connect's code.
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
			Code  string `json:"code"`
			Title string `json:"title"`
		}
		_ = json.Unmarshal(raw, &problem)
		text := problem.Title
		if text == "" {
			text = fmt.Sprintf("Connect HTTP %d", resp.StatusCode)
		}
		exit := clierr.ExitError
		if resp.StatusCode == http.StatusNotFound {
			exit = clierr.ExitNotFound
		}
		return &clierr.Error{Exit: exit, Code: problem.Code, Message: text}
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}
