package machinecmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
)

const (
	hvMachineID = "6f1d2c3b-4a59-4e6f-8a7b-9c0d1e2f3a4b"
	hvChangeID  = "7d1f4c52-3a8e-4b6d-9c21-5e0a8f2b9d10"
	hvSelfID    = "11111111-2222-4333-8444-555555555555"
	hvAdminID   = "99999999-8888-4777-8666-555555555555"
	hvPrevHash  = "sha256:cafe"
)

// fakeHandover serves the Connect authority endpoints for one machine. It keeps what the CLI sent.
type fakeHandover struct {
	mu        sync.Mutex
	pub       []byte           // this computer's device key (base64url in the chain)
	change    map[string]any   // the change the endpoints return
	offers    []map[string]any // GET /me/authority-changes
	proposed  []string         // propose bodies
	submitted []byte           // last submit body
	accepted  []byte           // last accept body
	declined  bool
	canceled  bool
}

func hvWriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// hvMachine is the machine listed and read by the tests.
func hvMachine(pending any) map[string]any {
	return map[string]any{
		"id": hvMachineID, "name": "pve", "kind": "LAB", "mine": true, "online": true, "policyVersion": 3,
		"permissions": []string{}, "authority": map[string]any{"type": "lab", "userId": hvAdminID},
		"pendingAuthorityChange": pending,
	}
}

// hvDoc is a machine-policy document carrying the authority change the offer names.
func hvDoc(t *testing.T, kind, owner, toType, toUser string, acceptance any) []byte {
	t.Helper()
	to := map[string]any{"type": toType}
	if toUser != "" {
		to["userId"] = toUser
	}
	change := map[string]any{"to": to}
	if acceptance != nil {
		change["acceptance"] = acceptance
	}
	raw, err := jcs.Marshal(map[string]any{
		"machineId": hvMachineID, "version": 3, "prevHash": hvPrevHash, "kind": kind, "ownerUserId": owner,
		"issuedAt": time.Now().UTC().Format(time.RFC3339), "authorityChange": change,
		"signers": []any{}, "grants": []any{}, "services": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// hvChange builds an AuthorityChange JSON value.
func hvChange(id, status string, target map[string]any, payload []byte, offerHash string) map[string]any {
	c := map[string]any{
		"id": id, "machineId": hvMachineID, "machineName": "pve", "status": status, "previousOwner": "keep",
		"target": target, "proposedBy": map[string]any{"userId": hvSelfID, "username": "henry"},
		"version": 3, "prevHash": hvPrevHash, "offerHash": offerHash, "signers": []any{}, "stale": false,
		"createdAt": time.Now().UTC().Format(time.RFC3339),
	}
	if payload != nil {
		c["payload"] = policy.EncodeBase64URL(payload)
	} else {
		c["payload"] = nil
	}
	return c
}

func (p *fakeHandover) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == "/api/v1/device-keys":
		chain := policy.EncodeBase64URL(p.pub)
		hvWriteJSON(w, http.StatusOK, map[string]any{
			"userId": hvSelfID, "chainRootKeyId": "sha256:" + strings.Repeat("0", 64),
			"items": []any{map[string]any{"id": "00000000-0000-4000-8000-000000000001", "kind": "CLI", "label": "desktop", "chainSeq": 0, "publicKey": chain, "createdAt": time.Now()}},
			"links": []any{},
		})
	case r.Method == http.MethodGet && path == "/api/v1/machines":
		hvWriteJSON(w, http.StatusOK, map[string]any{"items": []any{hvMachine(p.pendingOpen())}})
	case r.Method == http.MethodGet && path == "/api/v1/machines/"+hvMachineID:
		hvWriteJSON(w, http.StatusOK, hvMachine(p.pendingOpen()))
	case r.Method == http.MethodGet && path == "/api/v1/me/authority-changes":
		hvWriteJSON(w, http.StatusOK, map[string]any{"items": p.offers})
	case r.Method == http.MethodPost && path == "/api/v1/machines/"+hvMachineID+"/authority-changes":
		p.proposed = append(p.proposed, string(body))
		hvWriteJSON(w, http.StatusCreated, p.change)
	case r.Method == http.MethodGet && path == "/api/v1/machines/"+hvMachineID+"/authority-changes/"+hvChangeID:
		hvWriteJSON(w, http.StatusOK, p.change)
	case r.Method == http.MethodPost && path == "/api/v1/machines/"+hvMachineID+"/authority-changes/"+hvChangeID+"/accept":
		p.accepted = body
		p.change["status"] = "PENDING_SIGNATURE"
		hvWriteJSON(w, http.StatusOK, p.change)
	case r.Method == http.MethodPost && path == "/api/v1/machines/"+hvMachineID+"/authority-changes/"+hvChangeID+"/submit":
		p.submitted = body
		hvWriteJSON(w, http.StatusCreated, map[string]any{"machineId": hvMachineID, "version": 3, "headHash": "sha256:beef", "status": "APPLIED"})
	case r.Method == http.MethodPost && path == "/api/v1/machines/"+hvMachineID+"/authority-changes/"+hvChangeID+"/decline":
		p.declined = true
		p.change["status"] = "DECLINED"
		hvWriteJSON(w, http.StatusOK, p.change)
	case r.Method == http.MethodPost && path == "/api/v1/machines/"+hvMachineID+"/authority-changes/"+hvChangeID+"/cancel":
		p.canceled = true
		p.change["status"] = "CANCELED"
		hvWriteJSON(w, http.StatusOK, p.change)
	default:
		hvWriteJSON(w, http.StatusNotFound, map[string]any{"code": "not_found", "title": "not found " + path})
	}
}

// pendingOpen is the open change on the machine, or nil when none is open (as the machine detail shows it).
func (p *fakeHandover) pendingOpen() any {
	if p.change == nil || p.change["status"] == "APPLIED" {
		return nil
	}
	c := map[string]any{}
	for k, v := range p.change {
		if k != "payload" {
			c[k] = v
		}
	}
	return c
}

func setupHandover(t *testing.T, p *fakeHandover) *cmdtest.Env {
	t.Helper()
	connect := httptest.NewServer(p)
	t.Cleanup(connect.Close)
	t.Setenv("HSULAB_CONNECT", connect.URL+"/api/v1")
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	t.Setenv("HSULAB_CREDENTIAL_STORE", "file")
	portal := http.NewServeMux()
	portal.HandleFunc("POST /api/v1/me/connect-token", func(w http.ResponseWriter, _ *http.Request) {
		hvWriteJSON(w, http.StatusOK, map[string]any{"access_token": "connect-token", "expires_in": 300})
	})
	env := cmdtest.New(t, portal, nil)
	mgr, err := env.Factory.Auth()
	if err != nil {
		t.Fatal(err)
	}
	key, err := devicekey.Load(mgr.Portal)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := key.Pinned()
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.pub = pinned.Public
	p.mu.Unlock()
	return env
}

// verifiedEnvelope decodes a posted envelope and checks its signature is this computer's over the payload.
func verifiedEnvelope(t *testing.T, env *cmdtest.Env, raw []byte) policy.Envelope {
	t.Helper()
	var e policy.Envelope
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatalf("envelope: %v", err)
	}
	payload, err := policy.DecodeBase64URL(e.Payload)
	if err != nil {
		t.Fatal(err)
	}
	mgr, _ := env.Factory.Auth()
	key, err := devicekey.Load(mgr.Portal)
	if err != nil {
		t.Fatal(err)
	}
	pinned, _ := key.Pinned()
	if err := (policy.Verifier{}).VerifyPayload(payload, e.Signatures, []policy.PinnedKey{pinned}); err != nil {
		t.Fatalf("not this computer's signature over the payload: %v", err)
	}
	return e
}

func TestHandoverToLabSignsAndSubmitsAtOnce(t *testing.T) {
	offer := hvDoc(t, "LAB", hvAdminID, "lab", hvAdminID, nil)
	p := &fakeHandover{change: hvChange(hvChangeID, "PENDING_SIGNATURE", map[string]any{"type": "lab"}, offer, "sha256:offer")}
	env := setupHandover(t, p)
	if err := env.Run(newHandoverCmd, "pve", "--to", "lab", "--previous-owner", "keep", "--yes"); err != nil {
		t.Fatalf("handover: %v\n%s", err, env.ErrOut)
	}
	if p.submitted == nil {
		t.Fatal("the lab target was not signed and submitted")
	}
	e := verifiedEnvelope(t, env, p.submitted)
	payload, _ := policy.DecodeBase64URL(e.Payload)
	if string(payload) != string(offer) {
		t.Fatal("the submitted payload is not the offered document, byte for byte")
	}
	if !strings.Contains(env.Out.String(), `"status": "APPLIED"`) {
		t.Fatalf("result not printed:\n%s", env.Out)
	}
}

func TestHandoverToUserWaitsForAcceptance(t *testing.T) {
	p := &fakeHandover{change: hvChange(hvChangeID, "PENDING_ACCEPTANCE", map[string]any{"type": "user", "username": "ada"}, nil, "sha256:offer")}
	env := setupHandover(t, p)
	if err := env.Run(newHandoverCmd, "pve", "--to", "ada", "--previous-owner", "remove", "--yes"); err != nil {
		t.Fatalf("propose: %v\n%s", err, env.ErrOut)
	}
	if p.submitted != nil {
		t.Fatal("a user target must not be signed at proposal time")
	}
	if len(p.proposed) != 1 || !strings.Contains(p.proposed[0], `"previousOwner":"remove"`) || !strings.Contains(p.proposed[0], `"username":"ada"`) {
		t.Fatalf("proposal body: %v", p.proposed)
	}
	if !strings.Contains(env.Out.String(), `"next": "`) || !strings.Contains(env.Out.String(), "hsulab connect machine handover accept "+hvChangeID) {
		t.Fatalf("next step missing:\n%s", env.Out)
	}
}

func TestAcceptSignsTheAcceptanceOverTheOffer(t *testing.T) {
	offer := hvDoc(t, "PERSONAL", hvSelfID, "user", hvSelfID, nil)
	var doc policy.MachinePolicy
	if err := json.Unmarshal(offer, &doc); err != nil {
		t.Fatal(err)
	}
	hash, err := offerHashOf(doc)
	if err != nil {
		t.Fatal(err)
	}
	offerChange := hvChange(hvChangeID, "PENDING_ACCEPTANCE", map[string]any{"type": "user", "userId": hvSelfID}, offer, hash)
	p := &fakeHandover{change: offerChange, offers: []map[string]any{offerChange}}
	env := setupHandover(t, p)
	if err := env.Run(newHandoverCmd, "accept", hvChangeID[:8], "--yes"); err != nil {
		t.Fatalf("accept: %v\n%s", err, env.ErrOut)
	}
	e := verifiedEnvelope(t, env, p.accepted)
	payload, _ := policy.DecodeBase64URL(e.Payload)
	var acc policy.AuthorityAccept
	if err := json.Unmarshal(payload, &acc); err != nil {
		t.Fatal(err)
	}
	if acc.Type != policy.TypeAuthorityAccept || acc.OfferHash != hash || acc.PrevHash != hvPrevHash || acc.Version != 3 ||
		acc.MachineID != hvMachineID || acc.OwnerUserID != hvSelfID {
		t.Fatalf("acceptance does not name the offer: %+v", acc)
	}
	if len(e.Chains) == 0 {
		t.Fatal("the acceptance carries no chain proof")
	}
}

func TestAcceptRefusesAnOfferThatDiffersFromTheRecordedHash(t *testing.T) {
	offer := hvDoc(t, "PERSONAL", hvSelfID, "user", hvSelfID, nil)
	offerChange := hvChange(hvChangeID, "PENDING_ACCEPTANCE", map[string]any{"type": "user", "userId": hvSelfID}, offer, "sha256:someone-else")
	p := &fakeHandover{change: offerChange, offers: []map[string]any{offerChange}}
	env := setupHandover(t, p)
	err := env.Run(newHandoverCmd, "accept", hvChangeID, "--yes")
	if err == nil || err.Code != "offer_mismatch" {
		t.Fatalf("want offer_mismatch, got %v", err)
	}
	if p.accepted != nil {
		t.Fatal("accepted an offer that does not match the recorded hash")
	}
}

func TestCompleteSignsTheFinalDocumentAsItIs(t *testing.T) {
	final := hvDoc(t, "PERSONAL", hvSelfID, "user", hvSelfID, map[string]any{"type": "hsulab.machine-authority-accept/1"})
	p := &fakeHandover{change: hvChange(hvChangeID, "PENDING_SIGNATURE", map[string]any{"type": "user", "userId": hvSelfID}, final, "sha256:offer")}
	env := setupHandover(t, p)
	if err := env.Run(newHandoverCmd, "complete", hvChangeID, "--yes"); err != nil {
		t.Fatalf("complete: %v\n%s", err, env.ErrOut)
	}
	e := verifiedEnvelope(t, env, p.submitted)
	payload, _ := policy.DecodeBase64URL(e.Payload)
	if string(payload) != string(final) {
		t.Fatal("the final document was not submitted byte for byte")
	}
}

func TestCompleteRefusesAChangeThatIsNotReady(t *testing.T) {
	p := &fakeHandover{change: hvChange(hvChangeID, "PENDING_ACCEPTANCE", map[string]any{"type": "user", "userId": hvSelfID}, nil, "sha256:offer")}
	env := setupHandover(t, p)
	err := env.Run(newHandoverCmd, "complete", hvChangeID, "--yes")
	if err == nil || err.Code != "handover_not_ready" {
		t.Fatalf("want handover_not_ready, got %v", err)
	}
	if p.submitted != nil {
		t.Fatal("submitted a change that was not ready")
	}
}

func TestHandoverArgumentChecks(t *testing.T) {
	env := setupHandover(t, &fakeHandover{})
	if err := env.Run(newHandoverCmd, "pve"); err == nil || err.Code != "usage" {
		t.Fatalf("no --to: want usage, got %v", err)
	}
	if err := env.Run(newHandoverCmd, "pve", "--to", "ada", "--previous-owner", "sell", "--yes"); err == nil || err.Code != "usage" {
		t.Fatalf("bad --previous-owner: want usage, got %v", err)
	}
	if err := env.Run(newHandoverCmd, "--to", "ada"); err == nil || err.Code != "usage" {
		t.Fatalf("--to without a machine: want usage, got %v", err)
	}
}

func TestHandoverTargetParsing(t *testing.T) {
	lab, _ := handoverTarget("LAB")
	if string(lab.Type) != "lab" || lab.Username != nil || lab.UserId != nil {
		t.Fatalf("lab target: %+v", lab)
	}
	id := uuid.MustParse(hvSelfID)
	byID, _ := handoverTarget(hvSelfID)
	if byID.UserId == nil || *byID.UserId != id {
		t.Fatalf("user ID target: %+v", byID)
	}
	byName, _ := handoverTarget("@ada")
	if byName.Username == nil || *byName.Username != "ada" {
		t.Fatalf("username target: %+v", byName)
	}
}

// TestHandoverListAndEndings covers list (offers and open changes on machines), decline and cancel.
func TestHandoverListAndEndings(t *testing.T) {
	offer := hvDoc(t, "PERSONAL", hvSelfID, "user", hvSelfID, nil)
	open := hvChange(hvChangeID, "PENDING_ACCEPTANCE", map[string]any{"type": "user", "username": "ada"}, nil, "sha256:offer")
	p := &fakeHandover{change: open, offers: []map[string]any{hvChange(hvChangeID, "PENDING_ACCEPTANCE", map[string]any{"type": "user", "userId": hvSelfID}, offer, "sha256:offer")}}
	env := setupHandover(t, p)
	if err := env.Run(newHandoverCmd, "list"); err != nil {
		t.Fatalf("list: %v\n%s", err, env.ErrOut)
	}
	var rows []struct {
		ID   string `json:"id"`
		Role string `json:"role"`
	}
	if err := json.Unmarshal(env.Out.Bytes(), &rows); err != nil {
		t.Fatalf("list output: %v\n%s", err, env.Out)
	}
	if len(rows) != 2 || rows[0].ID != hvChangeID || rows[1].ID != hvChangeID {
		t.Fatalf("want the offer and the open change on the machine, got %+v", rows)
	}
	if err := env.Run(newHandoverCmd, "decline", hvChangeID); err != nil {
		t.Fatalf("decline: %v\n%s", err, env.ErrOut)
	}
	if !p.declined {
		t.Fatal("decline did not reach Connect")
	}
	if err := env.Run(newHandoverCmd, "cancel", hvChangeID[:8]); err != nil {
		t.Fatalf("cancel: %v\n%s", err, env.ErrOut)
	}
	if !p.canceled {
		t.Fatal("cancel did not reach Connect")
	}
}
