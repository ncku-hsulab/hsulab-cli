package machinecmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"

	"github.com/google/uuid"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// fakeLock plays hsulabd over its local socket: it returns a canned signed version and records the call.
type fakeLock struct {
	id       localapi.Identity
	signed   []byte
	signedBy []policy.SignerChain
}

func (f *fakeLock) Status(context.Context) (localapi.Status, error) {
	return localapi.Status{MachineID: testMachineID}, nil
}

func (f *fakeLock) Identity(context.Context) (localapi.Identity, error) { return f.id, nil }

func (f *fakeLock) ResetLock(_ context.Context, signers []policy.SignerChain) (json.RawMessage, error) {
	f.signedBy = signers
	return f.signed, nil
}

// lockConnect records the Connect calls the reset-lock makes, in order.
type lockConnect struct {
	mu    sync.Mutex
	calls []string
	link  []byte
	pol   []byte
}

func (c *lockConnect) handler(t *testing.T, chainServer http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/machines/{id}/policy/draft", func(w http.ResponseWriter, r *http.Request) {
		doc := policy.MachinePolicy{
			Type: policy.TypeMachinePolicy, MachineID: testMachineID, IssuedAt: policy.NewTimestamp(time.Unix(1_800_000_000, 0)),
			Signers: []policy.SignerChain{{UserID: "old-owner", RootKeyID: "sha256:" + strings.Repeat("0", 64)}},
		}
		payload, err := jcs.Marshal(doc)
		if err != nil {
			t.Errorf("draft payload: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"payload":"` + policy.EncodeBase64URL(payload) + `"}`))
	})
	mux.HandleFunc("GET /api/v1/machines/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"` + testMachineID + `","name":"gpu1"}`))
	})
	mux.HandleFunc("POST /api/v1/machines/{id}/machine-links", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.calls = append(c.calls, "machine-links")
		c.link = body
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"machineId":"` + testMachineID + `","keyId":"sha256:x"}`))
	})
	mux.HandleFunc("POST /api/v1/machines/{id}/policy", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.calls = append(c.calls, "policy")
		c.pol = body
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"machineId":"` + testMachineID + `","version":2}`))
	})
	mux.Handle("/", chainServer)
	return mux
}

// The reset-lock asks the machine to sign, uploads the MACHINE link first and the signed version second,
// and shows the words before anything is sent.
func TestPinToChainLinksThenUploadsSignedVersion(t *testing.T) {
	defer i18n.Set(i18n.English)()
	fc, _, _, key, _, machine := newFixtures(t)
	signed := []byte(`{"payload":"e30","signatures":[]}`)
	lock := &fakeLock{id: localapi.Identity{
		MachineKeyID: machine.KeyID(),
		Ed25519:      policy.EncodeBase64URL(machine.Ed25519Public()),
		X25519:       policy.EncodeBase64URL(machine.X25519Public()),
	}, signed: signed}
	rec := &lockConnect{}
	srv := httptest.NewServer(rec.handler(t, fc.handler(t)))
	t.Cleanup(srv.Close)
	api, err := connectapi.NewClientWithResponses(srv.URL + "/api/v1")
	if err != nil {
		t.Fatal(err)
	}

	var question string
	res, err := pinToChain(context.Background(), pinRequest{
		API: api, Key: key, Daemon: lock, MachineID: uuid.MustParse(testMachineID), Identity: lock.id,
		Confirm: func(q string) error { question = q; return nil },
	})
	if err != nil {
		t.Fatalf("reset-lock: %v", err)
	}
	if res.MachineName != "gpu1" || len(res.Signers) != 1 || res.Signers[0].UserID != testUserID {
		t.Fatalf("result = %+v", res)
	}
	if !strings.Contains(question, "Machine words:") || !strings.Contains(question, "New signer-chain words:") {
		t.Fatalf("question shows no words: %q", question)
	}
	if len(lock.signedBy) != 1 || lock.signedBy[0].UserID != testUserID {
		t.Fatalf("daemon asked to sign for %+v", lock.signedBy)
	}
	if strings.Join(rec.calls, ",") != "machine-links,policy" {
		t.Fatalf("connect calls = %v, want the link before the policy", rec.calls)
	}
	if !bytes.Equal(rec.pol, signed) {
		t.Fatalf("uploaded policy is not the daemon's signed version")
	}
	env, err := policy.DecodeEnvelope(rec.link)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var link policy.DeviceLink
	if err := json.Unmarshal(raw, &link); err != nil {
		t.Fatal(err)
	}
	if link.Kind != policy.KindMachine || link.UserID != testUserID || link.NewKey.PublicKey != policy.EncodeBase64URL(machine.Ed25519Public()) {
		t.Fatalf("machine link = %+v", link)
	}
}

// A declined confirmation sends nothing to the machine or to Connect.
func TestPinToChainDeclinedSendsNothing(t *testing.T) {
	fc, _, _, key, _, machine := newFixtures(t)
	lock := &fakeLock{id: localapi.Identity{
		MachineKeyID: machine.KeyID(),
		Ed25519:      policy.EncodeBase64URL(machine.Ed25519Public()),
		X25519:       policy.EncodeBase64URL(machine.X25519Public()),
	}}
	rec := &lockConnect{}
	srv := httptest.NewServer(rec.handler(t, fc.handler(t)))
	t.Cleanup(srv.Close)
	api, err := connectapi.NewClientWithResponses(srv.URL + "/api/v1")
	if err != nil {
		t.Fatal(err)
	}
	_, err = pinToChain(context.Background(), pinRequest{
		API: api, Key: key, Daemon: lock, MachineID: uuid.MustParse(testMachineID), Identity: lock.id,
		Confirm: func(string) error { return io.EOF },
	})
	if err == nil || len(rec.calls) != 0 || lock.signedBy != nil {
		t.Fatalf("declined reset-lock: err %v, calls %v, signed %v", err, rec.calls, lock.signedBy)
	}
}

// The sign-in gate: a missing or old auth_time is refused with recent_verification_required.
func TestCheckRecentSignInNeedsFreshAuthTime(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	token := func(claims string) string {
		return "eyJhbGciOiJFUzI1NiJ9." + policy.EncodeBase64URL([]byte(claims)) + ".sig"
	}
	if err := checkRecentSignIn(token(`{"sub":"x"}`), now); err == nil {
		t.Fatal("token without auth_time accepted")
	}
	old := token(`{"auth_time":` + strconv.FormatInt(now.Add(-6*time.Minute).Unix(), 10) + `}`)
	if err := checkRecentSignIn(old, now); err == nil {
		t.Fatal("six-minute-old sign-in accepted")
	}
	fresh := token(`{"auth_time":` + strconv.FormatInt(now.Add(-time.Minute).Unix(), 10) + `}`)
	if err := checkRecentSignIn(fresh, now); err != nil {
		t.Fatalf("fresh sign-in refused: %v", err)
	}
}

// The root step is one subprocess: the request goes in on stdin and the signed envelope comes back.
func TestSocketDaemonResetLockRunsRootStepWithRequest(t *testing.T) {
	signed := []byte(`{"payload":"e30","signatures":[]}`)
	var sent []byte
	prev := resetLockSudo
	resetLockSudo = func(_ context.Context, request []byte) (json.RawMessage, error) {
		sent = request
		return signed, nil
	}
	t.Cleanup(func() { resetLockSudo = prev })
	signers := []policy.SignerChain{{UserID: testUserID, RootKeyID: "sha256:" + strings.Repeat("1", 64)}}
	out, err := socketDaemon{}.ResetLock(context.Background(), signers)
	if err != nil || string(out) != string(signed) {
		t.Fatalf("out %s, err %v", out, err)
	}
	var req localapi.ResetLockRequest
	if err := json.Unmarshal(sent, &req); err != nil || len(req.Signers) != 1 || req.Signers[0].UserID != testUserID {
		t.Fatalf("request %s: %v", sent, err)
	}
}
