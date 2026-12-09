package devicecmd

import (
	"context"
	"errors"
	"net/http"
	"os"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
)

// `hsulab device reset` (signing UX, 2026-12-03): POST /device-keys/reset had no caller. A person who lost the devices
// of their chain starts a new one with this computer. The new root is a fresh key: the old key's ID is on every
// machine's revocation list after the reset, so it could never sign again.

func newResetCmd(f *cmdutil.Factory, s Session) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "reset",
		Short: "Reset signing so only this computer signs",
		Long: `Reset signing so only this computer signs, after you lost every passkey and computer that signed. Everything
that signed before stops, grants that depend on them end, and each of your machines needs
"hsulab connect machine reset-lock" once (without sudo: it asks for it). A reset needs a sign-in from the last 5 minutes; when yours is older,
the browser sign-in opens first.

With a passkey you can reset in the Portal instead (帳號安全 › Passkey › 重設簽署); the passkey then signs.`,
		Example: "  hsulab device reset",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if s.Ensure != nil {
				if err := s.Ensure(ctx); err != nil {
					return err
				}
			}
			streams := f.IOStreams
			cmdutil.Status(streams, "%s", msg.T("reset_summary"))
			if err := cmdutil.Confirm(streams, yes, msg.T("reset_question")); err != nil {
				return err
			}
			host, _ := os.Hostname()
			err := runReset(ctx, f, sanitize(host))
			if isRefusal(err, "recent_verification_required") && s.Login != nil {
				cmdutil.Status(streams, "%s", msg.T("reset_relogin"))
				if err := s.Login(ctx); err != nil {
					return err
				}
				err = runReset(ctx, f, sanitize(host))
			}
			if err != nil {
				return explainFirstUseError(err)
			}
			cmdutil.Status(streams, "%s", msg.T("reset_done"))
			return nil
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "reset without asking")
	return cmd
}

// resetSigner is what runReset needs: the current key (kept when the reset is refused) and a place for the new one.
type resetSigner struct {
	load    func() (*devicekey.Key, error)
	fresh   func() (*devicekey.Key, error)
	replace func(*devicekey.Key) error
}

// runReset signs a root link with a new key and posts it. The new key is stored before the request, so a reset that
// Connect accepted always leaves this computer holding the root; a refused reset puts the old key back.
func runReset(ctx context.Context, f *cmdutil.Factory, label string) error {
	mgr, err := f.Auth()
	if err != nil {
		return err
	}
	portal := mgr.Portal
	return resetWith(ctx, newConnect(f), resetSigner{
		load:    func() (*devicekey.Key, error) { return devicekey.Load(portal) },
		fresh:   devicekey.New,
		replace: func(k *devicekey.Key) error { return devicekey.Replace(portal, k) },
	}, label)
}

// connectCaller is the one Connect call runReset makes; tests replace it.
type connectCaller interface {
	do(ctx context.Context, method, path string, body, out any) error
}

func resetWith(ctx context.Context, c connectCaller, keys resetSigner, label string) error {
	var chain struct {
		UserID string `json:"userId"`
	}
	if err := c.do(ctx, http.MethodGet, "/device-keys", nil, &chain); err != nil {
		return err
	}
	old, err := keys.load()
	if err != nil {
		return err
	}
	next, err := keys.fresh()
	if err != nil {
		return err
	}
	pinned, err := next.Pinned()
	if err != nil {
		return err
	}
	root, err := next.Sign(policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: chain.UserID, ChainSeq: 0,
		NewKey: pinned.Ref(label), NoiseKey: policy.EncodeBase64URL(next.X25519Public()), Label: label,
	})
	if err != nil {
		return err
	}
	if err := keys.replace(next); err != nil {
		return err
	}
	if err := c.do(ctx, http.MethodPost, "/device-keys/reset", map[string]any{"root": root}, nil); err != nil {
		if restoreErr := keys.replace(old); restoreErr != nil {
			return &clierr.Error{Exit: clierr.ExitError, Code: "device_key_restore", Message: msg.T("reset_save_key"), Hint: msg.T("reset_save_key_hint"), Err: restoreErr}
		}
		var ce *clierr.Error
		if errors.As(err, &ce) && ce.Code != "" {
			return &rootRefused{Code: ce.Code}
		}
		return err
	}
	return nil
}
