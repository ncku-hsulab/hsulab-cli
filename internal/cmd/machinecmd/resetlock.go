package machinecmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/elevate"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// resetLockWindow is how old the owner's sign-in may be (PROTOCOL 12.1a, the chain-reset gate).
const resetLockWindow = 5 * time.Minute

// lockDaemon is the part of hsulabd the reset-lock uses, over its local socket.
type lockDaemon interface {
	Status(ctx context.Context) (localapi.Status, error)
	Identity(ctx context.Context) (localapi.Identity, error)
	ResetLock(ctx context.Context, signers []policy.SignerChain) (json.RawMessage, error)
}

// socketDaemon talks to hsulabd through its local API.
type socketDaemon struct{ c *localapi.Client }

func (d socketDaemon) Status(ctx context.Context) (localapi.Status, error) {
	var st localapi.Status
	err := d.c.Get(ctx, "status", &st)
	return st, err
}

func (d socketDaemon) Identity(ctx context.Context) (localapi.Identity, error) {
	var id localapi.Identity
	err := d.c.Get(ctx, "identity", &id)
	return id, err
}

// ResetLock has the machine key sign the next version. Only this step needs root, so it runs as the hidden
// `hsulab daemon reset-lock-sign` subprocess (PROTOCOL.md 12.1, I5). The keyring and the Portal token stay with
// the normal user.
func (d socketDaemon) ResetLock(ctx context.Context, signers []policy.SignerChain) (json.RawMessage, error) {
	body, err := json.Marshal(localapi.ResetLockRequest{Signers: signers})
	if err != nil {
		return nil, err
	}
	out, err := resetLockSudo(ctx, body)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// resetLockSignArgs is the root step's argument list.
var resetLockSignArgs = []string{"daemon", "reset-lock-sign"}

// resetLockSudo runs the root step: stdin carries the request, stdout the signed envelope. Tests replace it.
var resetLockSudo = func(ctx context.Context, request []byte) (json.RawMessage, error) {
	exe, err := elevate.Executable()
	if err != nil {
		return nil, err
	}
	return runResetLockSign(ctx, exe, rootHelperFromEnv(), request)
}

// runResetLockSign runs the root step the way `machine add` runs its daemon steps: through the root helper when
// the command was started with sudo (reexecAsOwner), directly when this process already is root (no second
// sudo), and otherwise through sudo with this binary's absolute path, which asks for the password.
func runResetLockSign(ctx context.Context, exe string, helper *rootHelper, request []byte) (json.RawMessage, error) {
	failed := func(err error) error {
		return &clierr.Error{Exit: clierr.ExitForbidden, Code: "reset_lock_sign_failed", Message: msg.T("reset_sign_failed"), Err: err}
	}
	if helper != nil {
		reply, err := helper.run(resetLockSignArgs, request)
		if err == nil && reply.Exit != 0 {
			_, _ = os.Stderr.Write(reply.Stderr)
			err = fmt.Errorf("exit status %d", reply.Exit)
		}
		if err != nil {
			return nil, failed(err)
		}
		return reply.Stdout, nil
	}
	var cmd *exec.Cmd
	if euid() == 0 {
		cmd = rootCommand(ctx, exe, resetLockSignArgs...)
	} else {
		cmd = sudoCommand(ctx, elevate.SudoArgs(exe, resetLockSignArgs, elevate.Env())...)
		cmdutil.FlushTerminalInput(os.Stdin) // keystrokes typed before sudo asks must not become the password
	}
	var out bytes.Buffer
	cmd.Stdin = bytes.NewReader(request)
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, failed(err)
	}
	return out.Bytes(), nil
}

func newResetLockCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "reset-lock",
		Short: "Re-pin this machine after you reset signing",
		Long: `Run on the machine after you reset signing on HsuLab Connect. The machine's own key signs
the next policy version with your new chain as the only signer, and this computer's device key links the
machine into that chain. Both are sent to HsuLab Connect. The command shows the machine words and the
signer-chain words first, and asks for confirmation.

Run it as your normal user, without sudo: it needs your sign-in made within the last five minutes (hsulab auth
login). Only the machine-key signature runs as root; the command asks sudo for it, which asks for the password.
Started with sudo anyway, it runs as the person who ran sudo and keeps only that step as root.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Started with sudo: the sign-in and the device key are the person's, so run as them.
			if done, err := reexecAsOwner(cmd.Context()); done || err != nil {
				return err
			}
			return runResetLock(cmd.Context(), f, socketDaemon{c: localapi.NewClient(localapi.Endpoint)}, yes)
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "confirm without asking")
	return cmd
}

// runResetLock performs the reset-lock with the given daemon.
func runResetLock(ctx context.Context, f *cmdutil.Factory, d lockDaemon, yes bool) error {
	token, err := connectapi.NewTokens(f.Portal).Token(ctx)
	if err != nil {
		return err
	}
	if err := checkRecentSignIn(token, time.Now()); err != nil {
		return err
	}
	st, err := d.Status(ctx)
	if err != nil {
		return err
	}
	if st.MachineID == "" {
		return &clierr.Error{Exit: clierr.ExitError, Code: "machine_not_enrolled", Message: msg.T("not_enrolled")}
	}
	machineID, err := parseID(st.MachineID)
	if err != nil {
		return err
	}
	id, err := d.Identity(ctx)
	if err != nil {
		return err
	}
	api, err := newConnect(f)
	if err != nil {
		return err
	}
	key, err := enrollmentKey(f)
	if err != nil {
		return err
	}
	res, err := pinToChain(ctx, pinRequest{API: api, Key: key, Daemon: d, MachineID: machineID, Identity: id, Confirm: func(q string) error {
		return cmdutil.Confirm(f.IOStreams, yes, q)
	}})
	if err != nil {
		return err
	}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(map[string]string{"machine": st.MachineID, "machineName": res.MachineName, "signers": signerList(res.Signers)}, func(t *output.Table) {
		t.Field("reset-lock", msg.T("reset_sent", res.MachineName))
	})
}

// pinRequest is what the reset-lock needs once the owner's sign-in and the machine are known.
type pinRequest struct {
	API       *connectapi.ClientWithResponses
	Key       *deviceKey
	Daemon    lockDaemon
	MachineID connectapi.Id
	Identity  localapi.Identity
	// Confirm shows the question and returns an error when the person declines.
	Confirm func(question string) error
}

// resetResult is what pinToChain sent.
type resetResult struct {
	MachineName string
	Signers     []policy.SignerChain
}

// pinToChain runs the Connect side of the reset-lock: it reads the owner's new chain, asks the machine to
// sign the next version, links the machine into the chain and uploads both, the link first.
func pinToChain(ctx context.Context, r pinRequest) (resetResult, error) {
	in, err := genesisInputsFor(ctx, r.API, r.Key, r.Identity)
	if err != nil {
		return resetResult{}, err
	}
	old, err := currentSigners(ctx, r.API, r.MachineID)
	if err != nil {
		return resetResult{}, err
	}
	name, err := machineNameOf(ctx, r.API, r.MachineID)
	if err != nil || name == "" {
		name = r.MachineID.String()
	}
	words, err := machineWords(r.Identity.Ed25519)
	if err != nil {
		return resetResult{}, err
	}
	question := msg.T("confirm_reset", words, signerWords([]policy.SignerChain{in.Signer}), signerList(old), signerList([]policy.SignerChain{in.Signer}))
	if err := r.Confirm(question); err != nil {
		return resetResult{}, err
	}
	signed, err := r.Daemon.ResetLock(ctx, []policy.SignerChain{in.Signer})
	if err != nil {
		return resetResult{}, err
	}
	link, err := signMachineLink(r.Key, in, name)
	if err != nil {
		return resetResult{}, err
	}
	// The MACHINE link goes up first, so the new version never arrives without its machine link.
	linkResp, err := r.API.PostMachineLinkWithBodyWithResponse(ctx, r.MachineID, "application/json", bytes.NewReader(link))
	if err != nil {
		return resetResult{}, err
	}
	if linkResp.StatusCode() != 201 {
		return resetResult{}, apiError(linkResp.StatusCode(), linkResp.Body)
	}
	policyResp, err := r.API.UploadMachinePolicyWithBodyWithResponse(ctx, r.MachineID, "application/json", bytes.NewReader(signed))
	if err != nil {
		return resetResult{}, err
	}
	if policyResp.StatusCode() != 201 {
		return resetResult{}, apiError(policyResp.StatusCode(), policyResp.Body)
	}
	return resetResult{MachineName: name, Signers: []policy.SignerChain{in.Signer}}, nil
}

// checkRecentSignIn refuses when the token's auth_time is missing or older than resetLockWindow. Connect
// enforces the same gate; this only explains it early. The token is read, not verified, here.
func checkRecentSignIn(token string, now time.Time) error {
	refused := &clierr.Error{
		Exit: clierr.ExitForbidden, Code: "recent_verification_required",
		Message: msg.T("reset_needs_recent"),
		Hint:    msg.T("hint_reset_needs_recent"),
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return refused
	}
	raw, err := policy.DecodeBase64URL(parts[1])
	if err != nil {
		return refused
	}
	var claims struct {
		AuthTime int64 `json:"auth_time"`
	}
	if json.Unmarshal(raw, &claims) != nil || claims.AuthTime == 0 {
		return refused
	}
	if now.Sub(time.Unix(claims.AuthTime, 0)) > resetLockWindow {
		return refused
	}
	return nil
}

// currentSigners reads the signers of the machine's current stored version (owner or administrator).
func currentSigners(ctx context.Context, api *connectapi.ClientWithResponses, id connectapi.Id) ([]policy.SignerChain, error) {
	resp, err := api.GetMachinePolicyDraftWithResponse(ctx, id, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode() != 200 {
		return nil, apiError(resp.StatusCode(), resp.Body)
	}
	var draft struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(resp.Body, &draft); err != nil {
		return nil, fmt.Errorf("read the policy draft: %w", err)
	}
	raw, err := policy.DecodeBase64URL(draft.Payload)
	if err != nil {
		return nil, fmt.Errorf("read the policy draft: %w", err)
	}
	var doc policy.MachinePolicy
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("read the policy draft: %w", err)
	}
	// The draft's signers are the current version's; the next version replaces them.
	return doc.Signers, nil
}

// machineNameOf reads the machine's display name for the link label.
func machineNameOf(ctx context.Context, api *connectapi.ClientWithResponses, id connectapi.Id) (string, error) {
	resp, err := api.GetMachineWithResponse(ctx, id)
	if err != nil {
		return "", err
	}
	if resp.JSON200 == nil {
		return "", apiError(resp.StatusCode(), resp.Body)
	}
	return resp.JSON200.Name, nil
}

// signerWords renders the six words of a signer set, the same way Connect shows them: the sorted
// "userId rootKeyId" lines, fingerprinted (PROTOCOL 12.1a, enrollment approval).
func signerWords(signers []policy.SignerChain) string {
	return strings.Join(wordlist.Fingerprint([]byte(signerLines(signers))), " ")
}

func signerLines(signers []policy.SignerChain) string {
	lines := make([]string, 0, len(signers))
	for _, s := range signers {
		lines = append(lines, s.UserID+" "+s.RootKeyID)
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

func signerList(signers []policy.SignerChain) string {
	if len(signers) == 0 {
		return "(none)"
	}
	parts := make([]string, 0, len(signers))
	for _, s := range signers {
		parts = append(parts, s.UserID)
	}
	return strings.Join(parts, ", ")
}
