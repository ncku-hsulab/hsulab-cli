package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// API serves the local API from the daemon's state.
type API struct {
	Daemon  *Daemon
	Policy  *policystore.Store
	Keys    *keys.Identity
	Backend keys.Capability
	Version string
	Now     func() time.Time
	// Restart asks the service manager for a restart after the response is sent.
	RestartFn func()
	// Settings holds the owner, auto-update flag and machine ID.
	Settings *SettingsStore
	// Connect runs the local forwards. Nil when forwarding is not configured. Hook: forward.
	Connect localapi.ConnectBackend
	// NamesProblem reports a failed system resolver setup. Nil when this daemon has no mesh.
	NamesProblem func() string
}

// Status implements localapi.Backend.
func (a *API) Status(context.Context) (localapi.Status, error) {
	st := a.Daemon.Status()
	settings := a.Settings.Get()
	version, _ := a.Policy.Version()
	names := ""
	if a.NamesProblem != nil {
		names = a.NamesProblem()
	}
	return localapi.Status{
		APIVersion:    localapi.Version,
		DaemonVersion: a.Version,
		MachineID:     settings.MachineID,
		MachineKeyID:  a.Keys.KeyID(),
		KeyBackend:    a.Backend.Backend,
		HardwareKey:   a.Backend.HardwareKey,
		PolicyVersion: version,
		Connected:     st.Connected,
		Transport:     st.Transport,
		AutoUpdate:    settings.AutoUpdate,
		Removed:       a.Policy.Removed(),
		Problem:       st.Problem,
		NamesProblem:  names,
	}, nil
}

// Identity implements localapi.Backend: public keys only.
func (a *API) Identity(context.Context) (localapi.Identity, error) {
	return localapi.Identity{
		MachineKeyID: a.Keys.KeyID(),
		Ed25519:      policy.EncodeBase64URL(a.Keys.Ed25519Public()),
		X25519:       policy.EncodeBase64URL(a.Keys.X25519Public()),
	}, nil
}

// ResetLock implements localapi.ResetLockBackend: it signs the next version with the machine key, keeping
// the current document and replacing the signers. Root on the machine already controls the key, so the
// signer set may change (PROTOCOL 12.1a, T-B3 follow-ups). The version is not applied here.
func (a *API) ResetLock(_ context.Context, req localapi.ResetLockRequest) (json.RawMessage, error) {
	if len(req.Signers) == 0 {
		return nil, &localapi.Problem{Code: "signers_missing", Message: "reset-lock needs the new signer chain"}
	}
	for _, chain := range req.Signers {
		if err := chain.Validate(); err != nil {
			return nil, &localapi.Problem{Code: "signer_invalid", Message: err.Error()}
		}
	}
	if err := checkResetOwner(a.Settings.Get().OwnerUserID, req.Signers); err != nil {
		return nil, err
	}
	env, err := a.Policy.ResetLockEnvelope(req.Signers, a.Keys.Ed25519Private, a.Now())
	if err != nil {
		code := policy.CodeOf(err)
		if code == "" {
			code = "reset_lock_refused"
		}
		return nil, &localapi.Problem{Code: code, Message: fmt.Sprintf("reset-lock refused: %v", err)}
	}
	return json.RawMessage(env), nil
}

// checkResetOwner refuses a reset-lock whose new signer chains do not belong to the machine's owner. A reset
// changes who may sign for the machine, so the chain may only be a new generation of the owner's own user ID:
// a root on the machine must not be able to hand the machine to another account.
func checkResetOwner(owner string, signers []policy.SignerChain) *localapi.Problem {
	if owner == "" {
		return &localapi.Problem{Code: "owner_unknown", Message: "這台機器還沒有擁有者，無法重設簽署者"}
	}
	for _, chain := range signers {
		if chain.UserID != owner {
			return &localapi.Problem{Code: "signer_not_owner", Message: "新的簽署者不屬於這台機器的擁有者，已拒絕重設"}
		}
	}
	return nil
}

// genesisKeysTimeout bounds the fetch of the Portal keys during enrollment. The reply must fit in the local API's write
// timeout (localapi.Serve, 30 seconds), or the CLI would not learn what happened.
const genesisKeysTimeout = 10 * time.Second

// Genesis implements localapi.Backend.
func (a *API) Genesis(ctx context.Context, req localapi.GenesisRequest) (uint64, error) {
	for _, chain := range req.Signers {
		if err := chain.Validate(); err != nil {
			return 0, &localapi.Problem{Code: "signer_invalid", Message: err.Error()}
		}
	}
	if len(req.Envelope) == 0 {
		return 0, &localapi.Problem{Code: "envelope_missing", Message: "genesis needs the signed version-1 policy"}
	}
	doc, err := a.Policy.InstallGenesis(req.Signers, []byte(req.Envelope), a.Now())
	if policy.CodeOf(err) == policy.CodeSignerNotInPreviousSet {
		// The chain may hold a link by Portal (PROTOCOL.md 12.36). A new daemon has no relay session yet, so it has never
		// fetched Portal's keys.
		fetch, cancel := context.WithTimeout(ctx, genesisKeysTimeout)
		loaded := a.Daemon.loadPortalKeys(fetch)
		cancel()
		if loaded {
			doc, err = a.Policy.InstallGenesis(req.Signers, []byte(req.Envelope), a.Now())
		}
	}
	if errors.Is(err, policystore.ErrAlreadyEnrolled) {
		return 0, &localapi.Problem{Code: "already_enrolled", Message: err.Error()}
	}
	if err != nil {
		return 0, &localapi.Problem{Code: policy.CodeOf(err), Message: fmt.Sprintf("policy rejected: %v", err)}
	}
	owner := ""
	if len(doc.Signers) > 0 {
		owner = doc.Signers[0].UserID
	}
	var proof []policy.Envelope
	if len(req.MachineProof) > 0 {
		// Only a proof this daemon verifies is stored: it names the owner, the machine key and the
		// machine's Noise key.
		if _, err := a.Policy.VerifyRequester(req.MachineProof, a.Keys.X25519Public()); err != nil {
			return 0, &localapi.Problem{Code: "machine_proof_invalid", Message: err.Error()}
		}
		proof = req.MachineProof
	}
	if err := a.Settings.Update(func(s *Settings) {
		s.MachineID = doc.MachineID
		s.OwnerUserID = owner
		s.MachineProof = proof
	}); err != nil {
		return 0, err
	}
	return doc.Version, nil
}

// Restart implements localapi.Backend.
func (a *API) Restart(context.Context) error {
	if a.RestartFn == nil {
		return &localapi.Problem{Code: "restart_unavailable", Message: "restart is not available"}
	}
	a.RestartFn()
	return nil
}

// GenesisJSON builds the request body for POST /v1/genesis from an envelope, its signers and the
// MACHINE device-link chain (machineProof) that lets the daemon originate forwards. It may be empty.
func GenesisJSON(signers []policy.SignerChain, envelope json.RawMessage, machineProof []policy.Envelope) ([]byte, error) {
	return json.Marshal(localapi.GenesisRequest{Signers: signers, Envelope: envelope, MachineProof: machineProof})
}
