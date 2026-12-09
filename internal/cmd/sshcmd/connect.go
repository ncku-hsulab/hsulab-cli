package sshcmd

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
)

// connectRemote reads HsuLab Connect with the signed-in person's token.
type connectRemote struct {
	f *cmdutil.Factory
}

func (r connectRemote) client() (*connectapi.ClientWithResponses, error) {
	return connectapi.NewAuthorizedClient(r.f.HTTP(), connectapi.NewTokens(r.f.Portal))
}

// machineExtras are the machine-detail fields direct SSH needs (PROTOCOL 12.1, "Contract additions":
// the machine public key, its key ID, its Noise key and the caller's grant ID). The generated type
// does not carry them yet, so they are read from the response body; a Connect without them leaves
// the machine unresolved for direct tunnels, and the commands say what is missing.
type machineExtras struct {
	MachineKey   string   `json:"machineKey"`
	MachineKeyID string   `json:"machineKeyId"`
	NoiseKey     string   `json:"noiseKey"`
	GrantID      string   `json:"grantId"`
	Online       bool     `json:"online"`
	OS           string   `json:"os"`
	OwnerUserID  string   `json:"ownerUserId"`
	Disabled     bool     `json:"disabled"`
	Permissions  []string `json:"permissions"`
	Reductions   []struct {
		Kind string `json:"kind"`
	} `json:"reductions"`
	Policy *struct {
		SSH struct {
			Enabled      bool            `json:"enabled"`
			PortalCert   bool            `json:"portalCert"`
			SharedServer json.RawMessage `json:"sharedServer"`
			AccountMap   []struct {
				Grantee struct {
					Type string `json:"type"`
					ID   string `json:"id"`
				} `json:"grantee"`
				Accounts []string `json:"accounts"`
			} `json:"accountMap"`
		} `json:"ssh"`
	} `json:"policy"`
	SSHLogin  *SSHLogin          `json:"sshLogin"`
	SSHLogins []LoginSource      `json:"sshLogins"`
	Services  []PublishedService `json:"services"`
	Admin     *struct {
		Forward bool `json:"forward"`
	} `json:"adminAccess"`
	Sshd *SshdStatus `json:"sshd"`
}

// sharedServerOn reads ssh.sharedServer: an object with enabled, or a bare boolean.
func sharedServerOn(raw json.RawMessage) bool {
	var on bool
	if json.Unmarshal(raw, &on) == nil {
		return on
	}
	var obj struct {
		Enabled bool `json:"enabled"`
	}
	return json.Unmarshal(raw, &obj) == nil && obj.Enabled
}

// Resolve implements Remote: the machine, the grant the tunnel names, the machine's Ed25519 key with
// its key ID (host-key verification) and its Noise key (the tunnel's pinned key).
func (r connectRemote) Resolve(ctx context.Context, name string) (Machine, error) {
	api, err := r.client()
	if err != nil {
		return Machine{}, err
	}
	res, err := api.GetMachineByNameWithResponse(ctx, &connectapi.GetMachineByNameParams{Name: name})
	if err != nil {
		return Machine{}, err
	}
	if res.JSON200 == nil {
		return Machine{}, apiRefusal(res.StatusCode(), res.Body)
	}
	d := res.JSON200
	m := Machine{ID: d.Id.String(), Name: d.Name}
	var extra machineExtras
	if err := json.Unmarshal(res.Body, &extra); err != nil {
		return Machine{}, fmt.Errorf("read machine %s: %w", name, err)
	}
	m.applyExtras(d.Mine, extra)
	return m, nil
}

// List implements Remote.
func (r connectRemote) List(ctx context.Context) ([]MachineRef, error) {
	api, err := r.client()
	if err != nil {
		return nil, err
	}
	res, err := api.ListMachinesWithResponse(ctx, &connectapi.ListMachinesParams{})
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, apiRefusal(res.StatusCode(), res.Body)
	}
	var body struct {
		Items []struct {
			Name        string   `json:"name"`
			Mine        bool     `json:"mine"`
			Disabled    bool     `json:"disabled"`
			Permissions []string `json:"permissions"`
		} `json:"items"`
	}
	if err := json.Unmarshal(res.Body, &body); err != nil {
		return nil, err
	}
	out := make([]MachineRef, 0, len(body.Items))
	for _, it := range body.Items {
		if it.Disabled {
			continue
		}
		out = append(out, MachineRef{Name: it.Name, CanSSH: it.Mine || contains(it.Permissions, "SSH")})
	}
	return out, nil
}

// HostKeys implements Remote.
func (r connectRemote) HostKeys(ctx context.Context, machineID string) ([]byte, error) {
	api, err := r.client()
	if err != nil {
		return nil, err
	}
	id, err := uuid.Parse(machineID)
	if err != nil {
		return nil, err
	}
	res, err := api.GetMachineSshHostKeysWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, apiRefusal(res.StatusCode(), res.Body)
	}
	// The machine-signed envelope is what clients verify (PROTOCOL.md 12.1, I5). The payload next to it is
	// for display only and is never trusted on its own.
	var doc struct {
		Envelope json.RawMessage `json:"envelope"`
	}
	if err := json.Unmarshal(res.Body, &doc); err != nil || len(doc.Envelope) == 0 || string(doc.Envelope) == "null" {
		return nil, &clierr.Error{Exit: clierr.ExitError, Code: "host_keys_unsigned", Message: msg.T("host_keys_unsigned")}
	}
	return doc.Envelope, nil
}

// SignCert implements Remote.
func (r connectRemote) SignCert(ctx context.Context, machineID, publicKey, deviceKeyID, account string) (Certificate, error) {
	api, err := r.client()
	if err != nil {
		return Certificate{}, err
	}
	id, err := uuid.Parse(machineID)
	if err != nil {
		return Certificate{}, err
	}
	device, err := r.deviceRow(ctx, api, deviceKeyID)
	if err != nil {
		return Certificate{}, err
	}
	body := connectapi.SshCertificateRequest{MachineId: id, PublicKey: strings.TrimSpace(publicKey), DeviceKeyId: device}
	if account != "" {
		body.Account = &account
	}
	res, err := api.CreateSshCertificateWithResponse(ctx, body)
	if err != nil {
		return Certificate{}, err
	}
	if res.JSON200 == nil {
		return Certificate{}, apiRefusal(res.StatusCode(), res.Body)
	}
	return Certificate{Line: res.JSON200.Certificate, ValidBefore: res.JSON200.ValidBefore, Principals: res.JSON200.Principals}, nil
}

// deviceRow finds the Connect row ID of the active device key keyID, which POST /ssh/certificates names.
func (r connectRemote) deviceRow(ctx context.Context, api *connectapi.ClientWithResponses, keyID string) (uuid.UUID, error) {
	res, err := api.ListDeviceKeysWithResponse(ctx)
	if err != nil {
		return uuid.UUID{}, err
	}
	if res.JSON200 == nil {
		return uuid.UUID{}, apiRefusal(res.StatusCode(), res.Body)
	}
	for _, k := range res.JSON200.Items {
		raw, err := policy.DecodeBase64URL(k.PublicKey)
		if err == nil && k.RevokedAt == nil && policy.KeyIDFor(raw) == keyID {
			return k.Id, nil
		}
	}
	return uuid.UUID{}, &Refusal{Status: http.StatusUnprocessableEntity, Code: codeDeviceNotReady}
}

// Chain implements Remote: the chain entries that prove the device key keyID (its proofLength prefix),
// and the user the chain belongs to.
func (r connectRemote) Chain(ctx context.Context, keyID string) (string, []policy.Envelope, error) {
	api, err := r.client()
	if err != nil {
		return "", nil, err
	}
	res, err := api.ListDeviceKeysWithResponse(ctx)
	if err != nil {
		return "", nil, err
	}
	if res.JSON200 == nil {
		return "", nil, apiRefusal(res.StatusCode(), res.Body)
	}
	for _, k := range res.JSON200.Items {
		raw, err := policy.DecodeBase64URL(k.PublicKey)
		if err != nil || policy.KeyIDFor(raw) != keyID || k.ProofLength == nil || *k.ProofLength > len(res.JSON200.Links) {
			continue
		}
		// The key's proof is the first proofLength entries of the chain (PROTOCOL.md 12.27).
		data, err := json.Marshal(res.JSON200.Links[:*k.ProofLength])
		if err != nil {
			return "", nil, err
		}
		var links []policy.Envelope
		if err := json.Unmarshal(data, &links); err != nil {
			return "", nil, err
		}
		return res.JSON200.UserId.String(), links, nil
	}
	return "", nil, errors.New("device_key_not_found")
}

// notOfferedCode is the stable problem code Connect answers when Portal-certificate login is not offered
// for the machine (PROTOCOL 12.1a, ssh cert --ensure).
const notOfferedCode = "portal_cert_not_offered"

// codeSignedOut is the refusal code of a Connect 401: the sign-in no longer gets Connect tokens.
const codeSignedOut = "signed_out"

// apiRefusal maps a non-2xx Connect answer. Refusals (401, 403, 404, 409, 422) become Refusal with
// Connect's problem code (http_<status> when the body has none); a 429 becomes RateLimited; anything
// else is an error.
func apiRefusal(status int, body []byte) error {
	var problem struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &problem)
	if problem.Code == notOfferedCode {
		return &Refusal{Status: status, Code: notOfferedCode}
	}
	code := problem.Code
	if code == "" {
		code = fmt.Sprintf("http_%d", status)
	}
	switch status {
	case http.StatusTooManyRequests:
		return &RateLimited{Status: status}
	case http.StatusUnauthorized:
		return &Refusal{Status: status, Code: codeSignedOut}
	case http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity:
		return &Refusal{Status: status, Code: code}
	}
	return fmt.Errorf("connect: HTTP %d: %s", status, strings.TrimSpace(string(body)))
}

// deviceIdentity is this computer's device key as the direct tunnel uses it.
type deviceIdentity struct {
	id    devicekey.Identity
	keyID string
}

func (d deviceIdentity) KeyID() string { return d.keyID }

func (d deviceIdentity) Noise() noise.Keypair {
	return noise.Keypair{Private: d.id.X25519Private, Public: d.id.X25519Public}
}

func (d deviceIdentity) TLSConfig(time.Time) (*tls.Config, error) {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{d.id.TLSCertificate},
		NextProtos:   []string{transport.ALPN},
	}, nil
}

// productionDevice returns this computer's device identity from the device key of the signed-in
// Portal. It needs no daemon.
func productionDevice(f *cmdutil.Factory) func() (Device, error) {
	return func() (Device, error) {
		cfg, err := f.Config()
		if err != nil {
			return nil, err
		}
		key, err := devicekey.Load(cfg.PortalURL())
		if err != nil {
			return nil, err
		}
		id, err := key.Identity(time.Now())
		if err != nil {
			return nil, err
		}
		return deviceIdentity{id: id, keyID: key.KeyID()}, nil
	}
}

// LedgerAccounts implements AccountRemote: GET /machines/{id}/accounts, the ledger hsulabd reports.
func (r connectRemote) LedgerAccounts(ctx context.Context, machineID string) ([]string, error) {
	api, err := r.client()
	if err != nil {
		return nil, err
	}
	id, err := parseMachineID(machineID)
	if err != nil {
		return nil, err
	}
	resp, err := api.ListMachineAccountsWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, apiRefusal(resp.StatusCode(), resp.Body)
	}
	out := make([]string, 0, len(resp.JSON200.Items))
	for _, it := range resp.JSON200.Items {
		out = append(out, it.Username)
	}
	return out, nil
}

// ConfirmAccount implements AccountRemote: POST /machines/{id}/account-confirmations. The answer is 202
// with the confirmation ID; pending asks Connect to wait for the person's approval.
func (r connectRemote) ConfirmAccount(ctx context.Context, machineID, account string, pending bool) (string, error) {
	api, err := r.client()
	if err != nil {
		return "", err
	}
	id, err := parseMachineID(machineID)
	if err != nil {
		return "", err
	}
	body := connectapi.AccountConfirmationRequest{Account: account}
	if pending {
		body.Pending = &pending
	}
	resp, err := api.PostAccountConfirmationWithResponse(ctx, id, body)
	if err != nil {
		return "", err
	}
	if resp.JSON202 == nil || resp.JSON202.Id.String() == "" {
		return "", apiRefusal(resp.StatusCode(), resp.Body)
	}
	return resp.JSON202.Id.String(), nil
}

// ConfirmationStatus implements AccountRemote: GET /machines/{id}/account-confirmations/{cid}.
func (r connectRemote) ConfirmationStatus(ctx context.Context, machineID, confirmationID string) (string, string, error) {
	api, err := r.client()
	if err != nil {
		return "", "", err
	}
	id, err := parseMachineID(machineID)
	if err != nil {
		return "", "", err
	}
	cid, err := uuid.Parse(confirmationID)
	if err != nil {
		return "", "", errors.New("connect: confirmation id is not a UUID")
	}
	resp, err := api.GetAccountConfirmationWithResponse(ctx, id, cid)
	if err != nil {
		return "", "", err
	}
	if resp.JSON200 == nil {
		return "", "", apiRefusal(resp.StatusCode(), resp.Body)
	}
	code := ""
	if resp.JSON200.Code != nil {
		code = *resp.JSON200.Code
	}
	return string(resp.JSON200.Status), code, nil
}

// parseMachineID reads a machine ID for the generated client.
func parseMachineID(s string) (uuid.UUID, error) {
	id, err := uuid.Parse(s)
	if err != nil {
		return uuid.UUID{}, errors.New("connect: machine id is not a UUID")
	}
	return id, nil
}

// applyExtras copies the MachineDetail fields read from the raw body (machineExtras) into m.
func (m *Machine) applyExtras(mine bool, extra machineExtras) {
	m.GrantID = extra.GrantID
	m.Mine, m.Online, m.OS, m.Disabled = mine, extra.Online, extra.OS, extra.Disabled
	// A lab administrator holds no owner or grant permission on a LAB machine; Connect offers their admin login as
	// sshLogin (PROTOCOL.md 12.7). grantId "admin" is not a signal here: Connect names it for any administrator,
	// including on a personal machine they do not own.
	m.CanSSH = mine || contains(extra.Permissions, "SSH") || (extra.SSHLogin != nil && len(extra.SSHLogin.Accounts) > 0)
	for _, r := range extra.Reductions {
		m.Reductions = append(m.Reductions, r.Kind)
	}
	if extra.Policy != nil {
		m.PortalCert = extra.Policy.SSH.PortalCert
		m.SSHEnabled = extra.Policy.SSH.Enabled
	}
	if mine && m.GrantID == "" {
		m.GrantID = "owner"
	}
	m.GenesisKeyID = extra.MachineKeyID
	if extra.Policy != nil {
		m.SharedServer = sharedServerOn(extra.Policy.SSH.SharedServer)
		m.NoPrincipals = mine
		for _, e := range extra.Policy.SSH.AccountMap {
			m.MappedAccounts = append(m.MappedAccounts, e.Accounts...)
			if e.Grantee.Type == "user" && e.Grantee.ID == extra.OwnerUserID && len(e.Accounts) > 0 {
				m.NoPrincipals = false
			}
		}
	}
	// A Connect with sshLogin knows the same-name default; its answer replaces the guess above.
	m.Login, m.Logins, m.Sshd, m.Services = extra.SSHLogin, extra.SSHLogins, extra.Sshd, extra.Services
	m.AdminForward = extra.Admin != nil && extra.Admin.Forward
	if m.Login != nil {
		m.NoPrincipals = len(m.Login.Accounts) == 0
	}
	if len(m.Logins) > 0 {
		// Administrators of a personal machine log in through their own source (PROTOCOL.md 12.28).
		m.NoPrincipals = len(m.LoginAccounts()) == 0
		m.CanSSH = m.CanSSH || !m.NoPrincipals
	}
	if raw, err := policy.DecodeBase64URL(extra.MachineKey); err == nil && len(raw) == ed25519.PublicKeySize {
		m.MachineKey = ed25519.PublicKey(raw)
	}
	if raw, err := policy.DecodeBase64URL(extra.NoiseKey); err == nil && len(raw) == 32 {
		m.NoiseKey = raw
	}
}
