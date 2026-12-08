package machinecmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"

	"golang.org/x/mod/semver"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/build"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/update"
)

// sshTargetPattern accepts user@host or host and nothing that ssh could read as an option.
var sshTargetPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*(@[A-Za-z0-9_][A-Za-z0-9_.-]*)?$`)

// sshRunner runs one command on the target over the system ssh client.
type sshRunner interface {
	Run(ctx context.Context, target, command string, stdin []byte, tty bool) ([]byte, error)
}

// systemSSH is the production runner: the system's ssh client, with the terminal attached when a
// sudo password may be asked.
type systemSSH struct {
	// Portal is the origin the remote daemon trusts (its install passes it). Empty means production.
	Portal string
}

// portalOrigin is the Portal origin a runner passes on install. Only the install step uses it.
func (s systemSSH) portalOrigin() string { return s.Portal }

func (systemSSH) Run(ctx context.Context, target, command string, stdin []byte, tty bool) ([]byte, error) {
	args := []string{}
	if tty {
		args = append(args, "-t")
	}
	args = append(args, target, command)
	cmd := exec.CommandContext(ctx, "ssh", args...) //nolint:gosec // target is validated; the command is a fixed template
	var out bytes.Buffer
	cmd.Stdout = &out
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	if tty {
		cmd.Stdin = nil
	}
	// Debug output: the remote command's own error text (it is hidden otherwise).
	if os.Getenv("HSULAB_DEBUG") != "" {
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Run(); err != nil {
		return out.Bytes(), fmt.Errorf(msg.T("ssh_failed"), target, err)
	}
	return out.Bytes(), nil
}

// Remote command templates. The CLI never builds them from user input except the validated target.
const (
	// remoteInstall installs the hsulab binary that remoteUpload placed (or that this computer runs). It never
	// fetches a script: the binary comes from the verified release of the running CLI version (installBinary).
	remoteInstall = `set -e; ` + remoteBin + `sudo "$H" daemon install --yes`
	// remotePlatform reports the remote kernel and machine type; it takes no input.
	remotePlatform = `uname -s; uname -m`
	// remoteHash prints the SHA-256 of the hsulab the remote would run (remoteBin), or nothing when there is
	// none. It takes no input. A copy already on PATH (for example /usr/local/bin) counts, not only ~/.local/bin.
	remoteHash = remoteBin + `if [ -n "$H" ] && [ -f "$H" ]; then (sha256sum "$H" 2>/dev/null || shasum -a 256 "$H") | cut -d ' ' -f 1; fi`
	// remoteUpload writes the verified binary read from stdin to the install path, replacing any older copy.
	remoteUpload   = `set -e; mkdir -p "$HOME/.local/bin"; T="$HOME/.local/bin/.hsulab.$$"; cat > "$T"; chmod 0755 "$T"; mv -f "$T" "$HOME/.local/bin/hsulab"`
	remoteIdentity = remoteBin + `sudo -n "$H" daemon identity`
	remoteGenesis  = remoteBin + `sudo -n "$H" daemon genesis --file -`
	// remoteUninstall rolls back an install of this enrollment, purging the machine key it made.
	remoteUninstall = remoteBin + `sudo -n "$H" daemon uninstall --yes --purge`
	// remoteBin sets H to the hsulab every remote step uses: the uploaded ~/.local/bin copy when present,
	// otherwise the one on PATH. Non-interactive ssh shells often lack ~/.local/bin on PATH, so all steps
	// resolve it the same way instead of relying on command -v alone.
	remoteBin = `H="$HOME/.local/bin/hsulab"; [ -x "$H" ] || H="$(command -v hsulab || true)"; `
)

// enrollResult is printed after a successful enrollment.
type enrollResult struct {
	MachineID string `json:"machineId"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Method    string `json:"method"`
	KeyID     string `json:"machineKeyId"`
	// MachineWords are the six words of the machine's public key, for comparison on the machine
	// (wordlist.Fingerprint, PROTOCOL 12.1 D13). SignerWords come from the approval response.
	MachineWords string `json:"machineWords,omitempty"`
	SignerWords  string `json:"signerChainWords,omitempty"`
	// Signers names the administrators a LAB genesis pinned.
	Signers []string `json:"signers,omitempty"`
	// installed is set once hsulabd is installed by this enrollment, so a failed attempt can roll it back.
	installed bool
}

// machineWords renders the fingerprint words of a base64url Ed25519 public key.
func machineWords(ed25519B64 string) (string, error) {
	pub, err := policy.DecodeBase64URL(ed25519B64)
	if err != nil {
		return "", fmt.Errorf("machine public key: %w", err)
	}
	return strings.Join(wordlist.Fingerprint(pub), " "), nil
}

// enrollSSH implements method B: install hsulabd over SSH, read back the public key, sign the
// genesis policy with the CLI device key, push the signer chain over SSH, and approve the
// enrollment with Connect.
func enrollSSH(ctx context.Context, ssh sshRunner, api *connectapi.ClientWithResponses, key *deviceKey, target, name, kind, joinSecret string, now func() time.Time) (enrollResult, error) {
	res := enrollResult{Name: name, Kind: kind, Method: "ssh"}
	// The local runner enrolls this computer, which has no SSH target: only a real target is checked.
	if target != "" && !sshTargetPattern.MatchString(target) {
		return res, clierr.UsageError("%s", msg.T("ssh_target_form", target))
	}
	if err := installBinary(ctx, ssh, target); err != nil {
		return res, err
	}
	// Only what this run installed is removed when the enrollment fails: an hsulabd that was already there stays.
	res.installed = true
	if r, ok := ssh.(interface{ installedThisRun() bool }); ok {
		res.installed = r.installedThisRun()
	}
	raw, err := readIdentityWhenReady(ctx, ssh, target)
	if err != nil {
		return res, &clierr.Error{Exit: clierr.ExitError, Code: "ssh_identity_failed", Message: msg.T("ssh_identity_failed", targetLabel(target), causeOf(err)), Err: err}
	}
	var id localapi.Identity
	if err := json.Unmarshal(raw, &id); err != nil {
		return res, fmt.Errorf("read machine identity: %w", err)
	}
	res.KeyID = id.MachineKeyID
	if res.MachineWords, err = machineWords(id.Ed25519); err != nil {
		return res, err
	}
	enrollment, err := createEnrollment(ctx, api, name, kind, id.Ed25519, id.X25519, joinSecret)
	if err != nil {
		return res, err
	}
	if enrollment.MachineId == (connectapi.Id{}) {
		return res, &clierr.Error{Exit: clierr.ExitError, Code: "machine_id_not_reserved", Message: msg.T("machine_id_not_reserved")}
	}
	res.MachineID = enrollment.MachineId.String()
	if enrollment.DeviceCode == nil {
		return res, &clierr.Error{Exit: clierr.ExitError, Code: "device_code_missing", Message: msg.T("device_code_missing")}
	}
	inputs, err := genesisInputsFor(ctx, api, key, id)
	if err != nil {
		return res, err
	}
	// A lab machine belongs to the lab: its genesis pins every current administrator chain, as Connect
	// lists them, so any of them can sign later changes. A join token pins its own set instead.
	if kind == "LAB" && joinSecret == "" {
		signers, names, err := labSigners(enrollment, inputs.Signer)
		if err != nil {
			return res, err
		}
		inputs.Signers, res.Signers = signers, names
	}
	approval, err := signGenesis(key, inputs, res.MachineID, name, kind, now())
	if err != nil {
		return res, err
	}
	proof, err := machineProofOf(inputs, approval)
	if err != nil {
		return res, err
	}
	push, err := json.Marshal(map[string]any{"signers": inputs.signerSet(), "envelope": json.RawMessage(approval), "machineProof": proof})
	if err != nil {
		return res, err
	}
	if _, err := ssh.Run(ctx, target, remoteGenesis, push, false); err != nil {
		return res, &clierr.Error{Exit: clierr.ExitError, Code: "ssh_genesis_failed", Message: msg.T("ssh_genesis_failed", targetLabel(target), causeOf(err)), Err: err}
	}
	signerWords, err := approveEnrollment(ctx, api, enrollment.Id.String(), *enrollment.DeviceCode, approval)
	if err != nil {
		return res, err
	}
	res.SignerWords = signerWords
	return res, nil
}

// createEnrollment asks Connect for an enrollment for the machine's public keys. The Noise key is
// required: the MACHINE device link names it, and daemon-originated forwards depend on that link. A
// joinSecret (LAB only) redeems a signed join token instead of an administrator's own enrollment.
func createEnrollment(ctx context.Context, api *connectapi.ClientWithResponses, name, kind, publicKey, noiseKey, joinSecret string) (*connectapi.Enrollment, error) {
	req := connectapi.CreateEnrollmentRequest{
		Name: name, Kind: connectapi.CreateEnrollmentRequestKind(kind), PublicKey: publicKey, NoiseKey: &noiseKey,
	}
	if joinSecret != "" {
		req.JoinSecret = &joinSecret
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	resp, err := api.CreateEnrollmentWithBodyWithResponse(ctx, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if resp.JSON201 == nil {
		return nil, apiError(resp.StatusCode(), resp.Body)
	}
	return resp.JSON201, nil
}

// approveEnrollment sends the signed genesis policy with the device code, and the MACHINE device link
// that Connect stores in the owner's chain (PROTOCOL 12.1, "Daemon-originated forwards").
func approveEnrollment(ctx context.Context, api *connectapi.ClientWithResponses, id, deviceCode string, approval []byte) (string, error) {
	body, err := json.Marshal(map[string]any{
		"deviceCode": deviceCode,
		"approval":   json.RawMessage(approval),
	})
	if err != nil {
		return "", err
	}
	parsed, err := parseID(id)
	if err != nil {
		return "", err
	}
	resp, err := api.ApproveEnrollmentWithBodyWithResponse(ctx, parsed, "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	if resp.JSON201 == nil {
		return "", apiError(resp.StatusCode(), resp.Body)
	}
	// The approver's signer chain words, for the machine owner to compare (PROTOCOL 12.1, D13). The
	// contract's summary promises them, but the 201 schema is MachineDetail, so read them from the body
	// and treat them as optional until Connect documents them on that schema.
	var approved struct {
		SignerChainWords string `json:"signerChainWords"`
	}
	_ = json.Unmarshal(resp.Body, &approved)
	return approved.SignerChainWords, nil
}

// genesisInputs are the parts of version 1 that come from Connect and the enrolment, not from the
// local device key: the user's chain root (pinned signer), the chain links that prove the device
// key's membership, and the machine's key IDs.
type genesisInputs struct {
	Signer policy.SignerChain
	// Signers is the pinned signer set when it is more than the approver's own chain (a LAB genesis).
	Signers      []policy.SignerChain
	Chain        []policy.ChainProof
	MachineKeyID string
	NoiseKeyID   string
	// MachinePub and NoisePub are the machine's Ed25519 and X25519 public keys, linked into the
	// owner's chain as a MACHINE device link.
	MachinePub []byte
	NoisePub   []byte
	// ChainSeq and HeadHash are the next link's position and the hash of the chain head, which the
	// MACHINE link must chain onto.
	ChainSeq uint64
	HeadHash string
}

// signerSet is the genesis signer set: Signers when set, else the approver's own chain.
func (in genesisInputs) signerSet() []policy.SignerChain {
	if len(in.Signers) > 0 {
		return in.Signers
	}
	return []policy.SignerChain{in.Signer}
}

// labSigners reads the administrator chains a LAB genesis must pin from the enrollment Connect created,
// with their names for the result. The approver's own chain must be one of them.
func labSigners(enr *connectapi.Enrollment, self policy.SignerChain) ([]policy.SignerChain, []string, error) {
	if enr.Signers == nil || len(*enr.Signers) == 0 {
		return nil, nil, &clierr.Error{Exit: clierr.ExitError, Code: "lab_signers_missing", Message: msg.T("lab_signers_missing")}
	}
	var chains []policy.SignerChain
	var names []string
	mine := false
	for _, s := range *enr.Signers {
		c := policy.SignerChain{UserID: s.UserId.String(), RootKeyID: s.ChainRootKeyId}
		mine = mine || c == self
		chains = append(chains, c)
		names = append(names, s.Name)
	}
	if !mine {
		return nil, nil, &clierr.Error{Exit: clierr.ExitError, Code: "lab_signer_not_self", Message: msg.T("lab_signer_not_self")}
	}
	return chains, names, nil
}

// genesisInputsFor reads the caller's device chain from Connect: the user ID and chain root, and the
// link envelopes from the root to this CLI key, which are the chain proof (PROTOCOL.md 4.1). The
// machine key and its Noise key come from the machine's own identity.
func genesisInputsFor(ctx context.Context, api *connectapi.ClientWithResponses, key *deviceKey, id localapi.Identity) (genesisInputs, error) {
	resp, err := api.ListDeviceKeysWithResponse(ctx)
	if err != nil {
		return genesisInputs{}, err
	}
	if resp.StatusCode() != http.StatusOK {
		return genesisInputs{}, apiError(resp.StatusCode(), resp.Body)
	}
	var chain struct {
		UserID         string `json:"userId"`
		ChainRootKeyID string `json:"chainRootKeyId"`
		Items          []struct {
			PublicKey string            `json:"publicKey"`
			ChainSeq  uint64            `json:"chainSeq"`
			Links     []json.RawMessage `json:"links"`
		} `json:"items"`
	}
	if err := json.Unmarshal(resp.Body, &chain); err != nil {
		return genesisInputs{}, fmt.Errorf("read the device chain: %w", err)
	}
	own, err := key.Pinned()
	if err != nil {
		return genesisInputs{}, err
	}
	mine := policy.EncodeBase64URL(own.Public)
	signing := false
	for _, item := range chain.Items {
		if item.PublicKey == mine && len(item.Links) > 0 {
			signing = true
		}
	}
	// The proof is the whole chain up to its head, not only this key's links: a MACHINE entry or another device
	// occupies a position, and an approval at position n must replay through every earlier entry (PROTOCOL.md 12.1a).
	links, err := wholeChain(chain.Items)
	if err != nil {
		return genesisInputs{}, err
	}
	if !signing {
		return genesisInputs{}, &clierr.Error{
			Exit: clierr.ExitError, Code: "device_key_not_registered",
			Message: msg.T("cli_key_not_in_chain"),
		}
	}
	machinePub, err := policy.DecodeBase64URL(id.Ed25519)
	if err != nil {
		return genesisInputs{}, fmt.Errorf("machine public key: %w", err)
	}
	noise, err := policy.DecodeBase64URL(id.X25519)
	if err != nil {
		return genesisInputs{}, fmt.Errorf("machine Noise key: %w", err)
	}
	next, head, err := chainHead(chain.Items)
	if err != nil {
		return genesisInputs{}, err
	}
	return genesisInputs{
		Signer:       policy.SignerChain{UserID: chain.UserID, RootKeyID: chain.ChainRootKeyID},
		Chain:        []policy.ChainProof{{Links: links}},
		MachineKeyID: policy.KeyIDFor(machinePub),
		NoiseKeyID:   policy.KeyIDFor(noise),
		MachinePub:   machinePub,
		NoisePub:     noise,
		ChainSeq:     next,
		HeadHash:     head,
	}, nil
}

// chainEntry returns the canonical bytes of a chain entry's device link and its chainSeq. An enrollment approval
// bundle stands for its embedded MACHINE link.
func chainEntry(payload []byte) ([]byte, uint64, error) {
	raw := payload
	if policy.IsApprovalPayload(payload) {
		var b struct {
			MachineLink json.RawMessage `json:"machineLink"`
		}
		if err := json.Unmarshal(payload, &b); err != nil {
			return nil, 0, err
		}
		raw = b.MachineLink
	}
	var pos struct {
		ChainSeq uint64 `json:"chainSeq"`
	}
	if err := json.Unmarshal(raw, &pos); err != nil {
		return nil, 0, err
	}
	return raw, pos.ChainSeq, nil
}

// wholeChain returns every chain entry, ordered by chainSeq, from the links Connect returns for all keys. Each key's
// link list is a prefix of the chain up to that key, so the union is the chain. A gap is an error.
func wholeChain(items []struct {
	PublicKey string            `json:"publicKey"`
	ChainSeq  uint64            `json:"chainSeq"`
	Links     []json.RawMessage `json:"links"`
},
) ([]policy.Envelope, error) {
	bySeq := map[uint64]policy.Envelope{}
	for _, item := range items {
		for _, raw := range item.Links {
			env, err := policy.DecodeEnvelope(raw)
			if err != nil {
				return nil, fmt.Errorf("read a chain link: %w", err)
			}
			payload, err := policy.DecodeBase64URL(env.Payload)
			if err != nil {
				return nil, fmt.Errorf("read a chain link: %w", err)
			}
			_, seq, err := chainEntry(payload)
			if err != nil {
				return nil, fmt.Errorf("read a chain link: %w", err)
			}
			bySeq[seq] = env
		}
	}
	out := make([]policy.Envelope, 0, len(bySeq))
	for i := uint64(0); i < uint64(len(bySeq)); i++ {
		env, ok := bySeq[i]
		if !ok {
			return nil, fmt.Errorf("the device chain has a gap at position %d", i)
		}
		out = append(out, env)
	}
	return out, nil
}

// chainHead finds the chain's next position and head hash from the links Connect returns: the
// link with the highest chainSeq is the head, and the next link follows it.
func chainHead(items []struct {
	PublicKey string            `json:"publicKey"`
	ChainSeq  uint64            `json:"chainSeq"`
	Links     []json.RawMessage `json:"links"`
},
) (uint64, string, error) {
	var (
		found bool
		top   uint64
		head  string
	)
	for _, item := range items {
		for _, raw := range item.Links {
			env, err := policy.DecodeEnvelope(raw)
			if err != nil {
				return 0, "", fmt.Errorf("read a chain link: %w", err)
			}
			payload, err := policy.DecodeBase64URL(env.Payload)
			if err != nil {
				return 0, "", fmt.Errorf("read a chain link: %w", err)
			}
			// A MACHINE entry is an approval bundle: its position and hash are those of the MACHINE link it embeds (PROTOCOL.md 12.1a).
			linkRaw, seq, err := chainEntry(payload)
			if err != nil {
				return 0, "", fmt.Errorf("read a chain link: %w", err)
			}
			if !found || seq > top {
				found, top, head = true, seq, policy.HashBase64URL(linkRaw)
			}
		}
	}
	if !found {
		return 0, "", errors.New("the device chain has no links to extend")
	}
	return top + 1, head, nil
}

// signGenesis builds the enrollment approval bundle (PROTOCOL.md 12.1a): the version-1 genesis for machineID and the
// MACHINE device link for the machine's keys, under one signature by the CLI device key with its chain proof. The
// owner is the approving user, fixed here at genesis; it is never taken from the first signer.
func signGenesis(key *deviceKey, in genesisInputs, machineID, name, kind string, now time.Time) ([]byte, error) {
	doc := policy.MachinePolicy{
		Type:          "hsulab.machine-policy/1",
		MachineID:     machineID,
		MachineKeyID:  in.MachineKeyID,
		NoiseKeyID:    in.NoiseKeyID,
		OwnerUserID:   in.Signer.UserID,
		Version:       1,
		PrevHash:      "",
		Kind:          kind,
		Signers:       in.signerSet(),
		AdminsAllowed: policy.AdminsAllowed{Tunnel: false, SSHAccounts: []string{}},
		SSH: policy.SSHPolicy{
			Enabled:      false,
			PortalCert:   false,
			AccountMap:   []policy.AccountMap{},
			SharedServer: policy.SharedServer{Enabled: false, Groups: []string{}},
		},
		Services: []policy.Service{},
		Grants:   []policy.Grant{},
		IssuedAt: policy.NewTimestamp(now),
	}
	bundle := policy.EnrollmentApproval{Type: policy.TypeEnrollmentApproval, Genesis: doc, MachineLink: machineLinkOf(in, name)}
	env, err := key.Sign(bundle)
	if err != nil {
		return nil, err
	}
	env.Chains = in.Chain
	return env.Canonical()
}

// machineLinkOf is the MACHINE device link for the machine's Ed25519 key and Noise key, at the chain's next position.
func machineLinkOf(in genesisInputs, name string) policy.DeviceLink {
	return policy.DeviceLink{
		Type:     policy.TypeDeviceLink,
		UserID:   in.Signer.UserID,
		ChainSeq: in.ChainSeq,
		PrevHash: in.HeadHash,
		NewKey:   mustMachineRef(in.MachinePub, name),
		NoiseKey: policy.EncodeBase64URL(in.NoisePub),
		Label:    name,
		Kind:     policy.KindMachine,
	}
}

func mustMachineRef(pub []byte, name string) policy.SignerRef {
	k, err := policy.NewEd25519Key(pub)
	if err != nil {
		panic(err)
	}
	return k.Ref(name)
}

// signMachineLink signs a standalone MACHINE device-link/1 document (reset-lock, resetlock.go). Enrollment does
// not use it: an enrollment approval embeds the link instead.
func signMachineLink(key *deviceKey, in genesisInputs, name string) ([]byte, error) {
	env, err := key.Sign(machineLinkOf(in, name))
	if err != nil {
		return nil, err
	}
	env.Chains = in.Chain
	return env.Canonical()
}

// machineProofOf is the chain a daemon presents as its requester identity (PROTOCOL.md 12.1, S6): the
// owner's device links from the chain root down to the signing key, then the MACHINE link.
func machineProofOf(in genesisInputs, approval []byte) ([]policy.Envelope, error) {
	bundle, err := policy.DecodeEnvelope(approval)
	if err != nil {
		return nil, fmt.Errorf("read the approval bundle: %w", err)
	}
	var proof []policy.Envelope
	for _, c := range in.Chain {
		proof = append(proof, c.Links...)
	}
	return append(proof, bundle), nil
}

// enrollDevice implements method A: Connect creates the enrollment without a token (the machine has no
// Portal sign-in), the user types the user code in the dashboard, and the machine polls with the poll
// secret until the enrollment is approved or expires (PROTOCOL.md 12.1, S5 follow-ups).
//
// Once Connect approves, the poll response carries the genesis document. The machine pins it only after
// the local confirmation of the signer-chain words (confirm), through pin.
func enrollDevice(ctx context.Context, api *connectapi.ClientWithResponses, pub, noiseKey string, name, kind, joinSecret string, out io.Writer, show func(url, code string) error, poll time.Duration, confirm func(signerWords string) error, pin genesisPinner) (enrollResult, error) {
	res := enrollResult{Name: name, Kind: kind, Method: "device-code"}
	enrollment, err := createEnrollment(ctx, api, name, kind, pub, noiseKey, joinSecret)
	if err != nil {
		return res, err
	}
	if enrollment.MachineId != (connectapi.Id{}) {
		res.MachineID = enrollment.MachineId.String()
	}
	if enrollment.VerificationUri == nil || enrollment.UserCode == nil || enrollment.PollSecret == nil {
		return res, &clierr.Error{Exit: clierr.ExitError, Code: "device_code_missing", Message: msg.T("code_and_secret_missing")}
	}
	if err := show(*enrollment.VerificationUri, *enrollment.UserCode); err != nil {
		return res, err
	}
	pollSecret := *enrollment.PollSecret
	parsed := enrollment.Id
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return res, clierr.ErrCanceled
		case <-ticker.C:
		}
		resp, err := api.GetEnrollmentWithResponse(ctx, parsed, &connectapi.GetEnrollmentParams{XEnrollmentSecret: &pollSecret})
		if err != nil {
			return res, err
		}
		if resp.JSON200 == nil {
			return res, apiError(resp.StatusCode(), resp.Body)
		}
		switch resp.JSON200.Status {
		case connectapi.EnrollmentStatusAPPROVED:
			fmt.Fprintln(out, msg.T("approved_in_portal"))
			// The poll itself carries the genesis document (method A, with the poll secret).
			var approved struct {
				Approval         json.RawMessage   `json:"approval"`
				SignerChainWords string            `json:"signerChainWords"`
				MachineProof     []json.RawMessage `json:"machineProof"`
			}
			if err := json.Unmarshal(resp.Body, &approved); err != nil || len(approved.Approval) == 0 {
				return res, &clierr.Error{Exit: clierr.ExitError, Code: "genesis_missing", Message: msg.T("genesis_missing")}
			}
			res.SignerWords = approved.SignerChainWords
			signers, err := genesisSigners(approved.Approval)
			if err != nil {
				return res, err
			}
			if err := confirm(approved.SignerChainWords); err != nil {
				return res, err
			}
			proof, err := decodeProof(approved.MachineProof)
			if err != nil {
				return res, err
			}
			if err := pin(ctx, signers, approved.Approval, proof); err != nil {
				return res, err
			}
			return res, nil
		case connectapi.EnrollmentStatusEXPIRED:
			return res, &clierr.Error{Exit: clierr.ExitError, Code: "enrollment_expired", Message: msg.T("enrollment_expired")}
		}
	}
}

// genesisPinner hands the approved genesis to the local daemon, which pins version 1 and stores the
// MACHINE proof that lets it originate forwards.
type genesisPinner func(ctx context.Context, signers []policy.SignerChain, envelope json.RawMessage, machineProof []policy.Envelope) error

// genesisSigners reads the signer chains that an approval bundle's genesis pins (its signed payload).
func genesisSigners(raw json.RawMessage) ([]policy.SignerChain, error) {
	env, err := policy.DecodeEnvelope(raw)
	if err != nil {
		return nil, fmt.Errorf("read the approval bundle: %w", err)
	}
	payload, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("read the approval bundle: %w", err)
	}
	doc, err := policy.MachinePolicyOf(payload)
	if err != nil {
		return nil, fmt.Errorf("read the approval bundle: %w", err)
	}
	if len(doc.Signers) == 0 {
		return nil, errors.New("the approval bundle pins no signers")
	}
	return doc.Signers, nil
}

// decodeProof reads the MACHINE proof that Connect returns with an approved method A enrollment.
func decodeProof(raw []json.RawMessage) ([]policy.Envelope, error) {
	proof := make([]policy.Envelope, 0, len(raw))
	for _, r := range raw {
		env, err := policy.DecodeEnvelope(r)
		if err != nil {
			return nil, fmt.Errorf("read the machine proof: %w", err)
		}
		proof = append(proof, env)
	}
	return proof, nil
}

// identityWaitTries and identityWaitStep bound how long enrollment waits for hsulabd to come up after the
// install. The service starts asynchronously, so its local socket can appear a moment after `daemon install`
// returns. Tests shorten the step.
var (
	identityWaitTries = 30
	identityWaitStep  = time.Second
)

// readIdentityWhenReady reads the machine identity over SSH, waiting for the freshly installed hsulabd to answer.
func readIdentityWhenReady(ctx context.Context, ssh sshRunner, target string) ([]byte, error) {
	var lastErr error
	for try := 0; try < identityWaitTries; try++ {
		raw, err := ssh.Run(ctx, target, remoteIdentity, nil, false)
		if err == nil {
			return raw, nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(identityWaitStep):
		}
	}
	return nil, lastErr
}

// targetLabel names where a step ran: the SSH target, or this computer.
func targetLabel(target string) string {
	if target == "" {
		return msg.T("this_computer_lower")
	}
	return target
}

// causeOf is what went wrong in a step, for the message: the step's own message rather than "exit status 1".
func causeOf(err error) string {
	e := clierr.AsError(err)
	if e.Message != "" {
		return e.Message
	}
	return err.Error()
}

// portalInstaller is implemented by the runners that install hsulabd for a given Portal.
type portalInstaller interface{ portalOrigin() string }

// installCommandFor is the install step for ssh: the fixed template, with --portal when the runner names a Portal.
// installBinary installs hsulab and hsulabd on the target. A remote target gets the binary of this CLI's exact
// release for its platform, verified against the signed checksums (fetchRemoteBinary), copied over ssh and then
// installed by sudo. This computer (no target) runs its own executable as the installer.
func installBinary(ctx context.Context, ssh sshRunner, target string) error {
	if target != "" {
		if err := uploadVerifiedBinary(ctx, ssh, target); err != nil {
			return err
		}
	}
	install, err := installCommandFor(ssh)
	if err != nil {
		return err
	}
	if _, err := ssh.Run(ctx, target, install, nil, true); err != nil {
		e := &clierr.Error{Exit: clierr.ExitError, Code: "ssh_install_failed", Message: msg.T("ssh_install_failed", targetLabel(target), causeOf(err)), Err: err}
		if inner := clierr.AsError(err); inner.Code == "already_enrolled" {
			return inner
		}
		return e
	}
	return nil
}

// fetchRemoteBinary returns the verified hsulab executable of this CLI's own release for goos and goarch. It is a
// variable so tests can supply bytes without a network.
var fetchRemoteBinary = func(ctx context.Context, goos, goarch string) ([]byte, error) {
	if !semver.IsValid(build.Version) {
		return nil, clierr.UsageError("%s", msg.T("not_release_build", build.Version))
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	return update.VerifiedBinary(ctx, client, build.Version, goos, goarch)
}

// uploadVerifiedBinary detects the target's platform, fetches the verified binary for it and copies the bytes over
// ssh into the install path. The copy happens without a terminal: the sudo step that follows needs one.
//
// Three cases avoid a copy, and the first needs no network:
//   - the remote's hsulab is byte-identical to this running release binary: it is reused as it is;
//   - the verified release binary has the remote's hash: the remote already has it;
//   - otherwise the verified bytes are copied. Unverified bytes are never installed.
func uploadVerifiedBinary(ctx context.Context, ssh sshRunner, target string) error {
	raw, err := ssh.Run(ctx, target, remotePlatform, nil, false)
	if err != nil {
		return &clierr.Error{Exit: clierr.ExitError, Code: "ssh_platform_failed", Message: msg.T("ssh_platform_failed", target), Err: err}
	}
	goos, goarch, err := parsePlatform(string(raw))
	if err != nil {
		return err
	}
	remote, err := remoteBinaryHash(ctx, ssh, target)
	if err != nil {
		return err
	}
	// Reusing the remote's copy when it is byte-identical to this running binary installs no new bytes, so it is
	// allowed for any build, development builds included.
	if remote != "" && goos == runtime.GOOS && goarch == runtime.GOARCH {
		if own, ok := runningBinaryHash(); ok && own == remote {
			return nil
		}
	}
	// A development build never downloads or copies a binary to a remote machine.
	if !semver.IsValid(build.Version) {
		return &clierr.Error{
			Exit: clierr.ExitError, Code: "dev_build_no_copy",
			Message: msg.T("dev_build_no_copy"),
		}
	}
	bin, err := fetchRemoteBinary(ctx, goos, goarch)
	if err != nil {
		return &clierr.Error{Exit: clierr.ExitError, Code: "remote_binary_unverified", Message: msg.T("remote_binary_unverified", goos, goarch), Err: err}
	}
	if remote != "" && remote == sha256Hex(bin) {
		return nil
	}
	if _, err := ssh.Run(ctx, target, remoteUpload, bin, false); err != nil {
		return &clierr.Error{Exit: clierr.ExitError, Code: "ssh_upload_failed", Message: msg.T("ssh_upload_failed", target), Err: err}
	}
	return nil
}

// remoteBinaryHash returns the SHA-256 (lower-case hex) of the hsulab already on target, or "" when there is none.
func remoteBinaryHash(ctx context.Context, ssh sshRunner, target string) (string, error) {
	raw, err := ssh.Run(ctx, target, remoteHash, nil, false)
	if err != nil {
		return "", &clierr.Error{Exit: clierr.ExitError, Code: "ssh_hash_failed", Message: msg.T("ssh_hash_failed", target), Err: err}
	}
	h := strings.ToLower(strings.TrimSpace(string(raw)))
	if len(h) != sha256.Size*2 || strings.Trim(h, "0123456789abcdef") != "" {
		return "", nil
	}
	return h, nil
}

// runningBinary returns this process's executable file name. Tests replace it.
var runningBinary = os.Executable

// runningBinaryHash is the SHA-256 of this running CLI, for any build.
func runningBinaryHash() (string, bool) {
	exe, err := runningBinary()
	if err != nil {
		return "", false
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		return "", false
	}
	return sha256Hex(data), true
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// parsePlatform maps `uname -s` and `uname -m` output to the GOOS and GOARCH of a release archive.
func parsePlatform(out string) (goos, goarch string, err error) {
	fields := strings.Fields(out)
	if len(fields) != 2 {
		return "", "", errors.New(msg.T("remote_platform_unknown", strings.TrimSpace(out)))
	}
	switch fields[0] {
	case "Linux":
		goos = "linux"
	case "Darwin":
		goos = "darwin"
	default:
		return "", "", clierr.UsageError("%s", msg.T("remote_os_unsupported", fields[0]))
	}
	switch fields[1] {
	case "x86_64", "amd64":
		goarch = "amd64"
	case "arm64", "aarch64":
		goarch = "arm64"
	default:
		return "", "", clierr.UsageError("%s", msg.T("remote_arch_unsupported", fields[1]))
	}
	return goos, goarch, nil
}

func installCommandFor(ssh sshRunner) (string, error) {
	p, ok := ssh.(portalInstaller)
	if !ok || p.portalOrigin() == "" {
		return remoteInstall, nil
	}
	return remoteInstallFor(p.portalOrigin())
}

// portalOriginPattern is the shape of an origin that may be quoted into the remote command (no quotes, spaces or
// shell syntax). The daemon re-checks it with verifierFor.
var portalOriginPattern = regexp.MustCompile(`^https?://[A-Za-z0-9.:\[\]-]+$`)

// remoteInstallFor is remoteInstall with --portal, for a Portal origin that the remote daemon must trust.
func remoteInstallFor(origin string) (string, error) {
	if !portalOriginPattern.MatchString(origin) {
		return "", clierr.UsageError("%s", msg.T("portal_origin_remote", origin))
	}
	return remoteInstall + " --portal '" + origin + "'", nil
}
