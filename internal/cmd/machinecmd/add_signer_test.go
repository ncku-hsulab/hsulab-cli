//go:build !windows

package machinecmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// fakeSSHClient puts an `ssh` on PATH that plays a machine with the given identity. It keeps the genesis it is sent in the
// returned file.
func fakeSSHClient(t *testing.T, id localapi.Identity) string {
	t.Helper()
	dir := t.TempDir()
	raw, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(dir, "identity"), raw, 0o600)
	writeTestFile(t, filepath.Join(dir, "ssh"), []byte(`#!/bin/sh
for command; do :; done
case "$command" in
*"daemon identity") cat "`+dir+`/identity" ;;
*"daemon genesis"*) cat > "`+dir+`/genesis" ;;
"uname"*) printf 'Linux\nx86_64\n' ;;
*) cat > /dev/null ;;
esac
`), 0o700)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return filepath.Join(dir, "genesis")
}

func writeTestFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}

// On a computer whose key was revoked, `machine add` gets a new key approved and signs the enrollment with that one.
func TestRunAddSignsWithTheRenewedKey(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("HSULAB_NO_TTY", "")
	fc, _, _, _, st, machine := newFixtures(t)
	portal := http.NewServeMux()
	portal.HandleFunc("POST /api/v1/me/connect-token", func(w http.ResponseWriter, _ *http.Request) {
		hvWriteJSON(w, http.StatusOK, map[string]any{"access_token": "connect-token", "expires_in": 300})
	})
	env := cmdtest.New(t, portal, nil)
	mgr, err := env.Factory.Auth()
	if err != nil {
		t.Fatal(err)
	}
	old, err := devicekey.Load(mgr.Portal)
	if err != nil {
		t.Fatal(err)
	}
	fc.chain = `{"userId":"` + testUserID + `","chainRootKeyId":"root","links":[],"items":[{"publicKey":"another","chainSeq":0}],"retiredKeyIds":["` + old.KeyID() + `"]}`

	mux := http.NewServeMux()
	mux.Handle("/", fc.handler(t))
	mux.HandleFunc("POST /api/v1/device-keys/pending", func(w http.ResponseWriter, r *http.Request) {
		renewed, err := devicekey.Load(mgr.Portal)
		var body struct{ PublicKey string }
		if err != nil || json.NewDecoder(r.Body).Decode(&body) != nil || body.PublicKey != policy.EncodeBase64URL(renewed.Ed25519Public()) {
			t.Errorf("the approval is for %q: %v", body.PublicKey, err)
		}
		fc.setChain(t, renewed) // The person approves at once.
		hvWriteJSON(w, http.StatusCreated, map[string]any{"code": "ABCDE-FGHJK", "words": wordlist.Fingerprint(renewed.Ed25519Public()), "expiresAt": "2030-01-01T00:00:00Z"})
	})
	mux.HandleFunc("GET /api/v1/device-link-requests/{code}", func(w http.ResponseWriter, _ *http.Request) {
		hvWriteJSON(w, http.StatusOK, map[string]any{"code": "ABCDE-FGHJK", "status": "LINKED", "words": []string{}, "expiresAt": "2030-01-01T00:00:00Z"})
	})
	connect := httptest.NewServer(mux)
	t.Cleanup(connect.Close)
	t.Setenv("HSULAB_CONNECT", connect.URL+"/api/v1")
	genesis := fakeSSHClient(t, localapi.Identity{
		MachineKeyID: machine.KeyID(), Ed25519: policy.EncodeBase64URL(machine.Ed25519Public()), X25519: policy.EncodeBase64URL(machine.X25519Public()),
	})
	streams, feed := iostreams.NewFeeder()
	defer feed.End()
	env.Factory.IOStreams = streams

	if err := runAdd(t.Context(), env.Factory, addRequest{target: "ops@gpu1.example.edu", name: "gpu1", kind: "PERSONAL", yes: true}); err != nil {
		t.Fatalf("%v\n%s", err, streams.ErrOut)
	}
	renewed, err := devicekey.Load(mgr.Portal)
	if err != nil || renewed.KeyID() == old.KeyID() {
		t.Fatal("the revoked key was kept", err)
	}
	raw, err := os.ReadFile(genesis)
	if err != nil {
		t.Fatal(err)
	}
	var sent localapi.GenesisRequest
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sent.Envelope), renewed.KeyID()) || strings.Contains(string(raw), old.KeyID()) {
		t.Fatalf("not signed with the new key: %s", raw)
	}
	if _, err := st.InstallGenesis(sent.Signers, sent.Envelope, env.Factory.Now()); err != nil {
		t.Fatal("the machine refuses the enrollment", err)
	}
}
