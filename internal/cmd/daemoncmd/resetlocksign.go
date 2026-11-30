package daemoncmd

import (
	"context"
	"encoding/json"
	"io"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// lockSigner asks hsulabd to sign a local reset-lock version with the machine key.
type lockSigner interface {
	ResetLock(ctx context.Context, req localapi.ResetLockRequest) (json.RawMessage, error)
}

// socketSigner is lockSigner over hsulabd's local socket.
type socketSigner struct{ c *localapi.Client }

func (s socketSigner) ResetLock(ctx context.Context, req localapi.ResetLockRequest) (json.RawMessage, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	var out json.RawMessage
	err = s.c.Post(ctx, "reset-lock", body, &out)
	return out, err
}

// newResetLockSignCmd is the root step of `hsulab machine reset-lock`. It is hidden: the CLI runs it as
// `sudo hsulab daemon reset-lock-sign`, feeds {"signers": [...]} on stdin and reads the signed envelope from
// stdout. It touches nothing else; the user's keyring and token stay with the normal user.
func newResetLockSignCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:    "reset-lock-sign",
		Short:  "Sign the next policy version with the machine key (used by machine reset-lock)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := hostFor()
			if err != nil {
				return err
			}
			if !h.Elevated() {
				return &clierr.Error{Exit: clierr.ExitForbidden, Code: "not_elevated", Message: "reset-lock-sign needs administrator rights (run with sudo)"}
			}
			return runResetLockSign(cmd.Context(), socketSigner{c: localapi.NewClient(layoutFor(h).Endpoint)}, f.IOStreams.In, cmd.OutOrStdout())
		},
	}
}

// runResetLockSign reads the request from in, has hsulabd sign it and writes the envelope to out.
func runResetLockSign(ctx context.Context, signer lockSigner, in io.Reader, out io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(in, 1<<20))
	if err != nil {
		return err
	}
	var req localapi.ResetLockRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return clierr.UsageError("reset-lock request: %v", err)
	}
	signed, err := signer.ResetLock(ctx, req)
	if err != nil {
		return &clierr.Error{Exit: clierr.ExitError, Code: "reset_lock_refused", Message: err.Error()}
	}
	_, err = out.Write(signed)
	return err
}
