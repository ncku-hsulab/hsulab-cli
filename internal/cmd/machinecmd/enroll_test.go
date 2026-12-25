package machinecmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/build"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

const (
	testEnrollmentID = "5b1e2c3a-0000-4000-8000-000000000001"
	testMachineID    = "5b1e2c3a-0000-4000-8000-000000000002"
)

// fakeConnect serves the enrollment endpoints and records what the CLI sent.
type fakeConnect struct {
	// chain is the GET /device-keys body: the caller's chain with the CLI key as root.
	chain     string
	mu        sync.Mutex
	approved  []byte
	polls     int
	pollsDone int // polls that report APPROVED
	publicKey string
}

func (f *fakeConnect) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/device-keys", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(f.chain))
	})
	mux.HandleFunc("POST /api/v1/enrollments", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req connectapi.CreateEnrollmentRequest
		if err := json.Unmarshal(body, &req); err != nil {
			t.Errorf("bad enrollment body: %v", err)
		}
		f.mu.Lock()
		f.publicKey = req.PublicKey
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"` + testEnrollmentID + `","name":"` + req.Name + `","kind":"PERSONAL","status":"PENDING",` +
			`"deviceCode":"DEV-CODE-123","verificationUrl":"https://portal.hsulab.net/connect/approve","userCode":"ABCDE-FGHJK","verificationUri":"https://portal.hsulab.net/connect/approve","pollSecret":"poll-secret-test","machineId":"` + testMachineID + `",` +
			`"expiresAt":"2030-01-01T00:00:00Z"}`))
	})
	mux.HandleFunc("POST /api/v1/enrollments/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.approved = body
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"` + testMachineID + `","name":"gpu1","kind":"PERSONAL","online":false,"policyVersion":1,"mine":true,` +
			`"permissions":[],"addresses":[],"services":[],"grants":[]}`))
	})
	mux.HandleFunc("GET /api/v1/enrollments/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.polls++
		status := "PENDING"
		if f.polls >= 2 {
			status = "APPROVED"
			f.pollsDone++
		}
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"` + testEnrollmentID + `","name":"gpu1","kind":"PERSONAL","status":"` + status + `","expiresAt":"2030-01-01T00:00:00Z"}`))
	})
	return mux
}

// fakeSSH plays the remote machine: hsulab install, daemon identity and daemon genesis. The
// genesis is handed to a real policy store, so the test checks the daemon's own acceptance.
type fakeSSH struct {
	t        *testing.T
	identity localapi.Identity
	store    *policystore.Store
	commands []string
	pushed   []byte
	// uploaded is the binary copied to the machine (remoteUpload's stdin).
	uploaded []byte
	// platform is the `uname -s; uname -m` output of the remote ("" means Linux amd64).
	platform string
	// remoteHashOut is what the machine reports for its installed hsulab (remoteHash): "" for none.
	remoteHashOut string
}

func (f *fakeSSH) Run(_ context.Context, target, command string, stdin []byte, _ bool) ([]byte, error) {
	f.commands = append(f.commands, command)
	switch {
	case command == remotePlatform:
		if f.platform != "" {
			return []byte(f.platform), nil
		}
		// The default remote is an explicit Linux amd64 machine, whatever the test host is.
		return []byte("Linux\nx86_64\n"), nil
	case command == remoteUpload:
		f.uploaded = stdin
		return nil, nil
	case command == remoteHash:
		return []byte(f.remoteHashOut + "\n"), nil
	case strings.Contains(command, "daemon install"):
		return nil, nil
	case strings.Contains(command, "daemon identity"):
		return json.Marshal(f.identity)
	case strings.Contains(command, "daemon genesis"):
		f.pushed = stdin
		var req localapi.GenesisRequest
		if err := json.Unmarshal(stdin, &req); err != nil {
			return nil, err
		}
		if _, err := f.store.InstallGenesis(req.Signers, req.Envelope, time.Now()); err != nil {
			return nil, err
		}
		return []byte(`{"version":1}`), nil
	}
	return nil, nil
}

// pipedToShell matches a pipe into sh or bash (not || or shasum).
var pipedToShell = regexp.MustCompile(`\|\s*(sh|bash)\b`)

// samePlatformRemote is the `uname` output of a POSIX machine with the test host's own GOOS and GOARCH. Same-platform
// cases need it; a Windows host has no POSIX remote to compare with, so those cases skip there.
func samePlatformRemote(t *testing.T) string {
	t.Helper()
	goos := map[string]string{"linux": "Linux", "darwin": "Darwin"}[runtime.GOOS]
	machine := map[string]string{"amd64": "x86_64", "arm64": "arm64"}[runtime.GOARCH]
	if goos == "" || machine == "" {
		t.Skipf("no POSIX remote with this host's platform (%s/%s)", runtime.GOOS, runtime.GOARCH)
	}
	return goos + "\n" + machine + "\n"
}

// fakeRemoteBinary is the verified binary the tests copy to a remote machine.
var fakeRemoteBinary = []byte("VERIFIED-HSULAB")

func newFixtures(t *testing.T) (*fakeConnect, *httptest.Server, *connectapi.ClientWithResponses, *deviceKey, *policystore.Store, keys.Identity) {
	t.Helper()
	prevFetch := fetchRemoteBinary
	fetchRemoteBinary = func(context.Context, string, string) ([]byte, error) { return fakeRemoteBinary, nil }
	t.Cleanup(func() { fetchRemoteBinary = prevFetch })
	// The fixtures stand in for a release build: a development build never copies to a remote (its own test covers that).
	prevVersion := build.Version
	build.Version = "v1.0.0"
	t.Cleanup(func() { build.Version = prevVersion })
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	t.Setenv("HSULAB_CREDENTIAL_STORE", "file")
	fc := &fakeConnect{}
	srv := httptest.NewServer(fc.handler(t))
	t.Cleanup(srv.Close)
	api, err := connectapi.NewClientWithResponses(srv.URL + "/api/v1")
	if err != nil {
		t.Fatal(err)
	}
	key, err := loadDeviceKey("https://portal.hsulab.net")
	if err != nil {
		t.Fatal(err)
	}
	machine, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	fc.setChain(t, key)
	st, err := policystore.Open(filepath.Join(t.TempDir(), "policy.json"), "", machine.KeyID(), nil, policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}})
	if err != nil {
		t.Fatal(err)
	}
	return fc, srv, api, key, st, *machine
}

func TestEnrollSSHPushesSignedGenesisAndApproves(t *testing.T) {
	fc, _, api, key, st, machine := newFixtures(t)
	ssh := &fakeSSH{t: t, store: st, identity: localapi.Identity{
		MachineKeyID: machine.KeyID(),
		Ed25519:      policy.EncodeBase64URL(machine.Ed25519Public()),
		X25519:       policy.EncodeBase64URL(machine.X25519Public()),
	}}
	res, err := enrollSSH(context.Background(), ssh, api, key, "ops@gpu1.example.edu", "gpu1", "PERSONAL", "", time.Now)
	if err != nil {
		t.Fatalf("enrollSSH: %v", err)
	}
	if res.MachineID != testMachineID {
		t.Fatalf("machine id %q", res.MachineID)
	}
	// The machine accepted version 1 through its own policy store.
	v, _ := st.Version()
	if v != 1 {
		t.Fatalf("machine policy version = %d", v)
	}
	doc, err := st.Policy()
	if err != nil || doc.MachineID != testMachineID {
		t.Fatalf("machine policy: %+v %v", doc, err)
	}
	// Connect got the same envelope, approved with the device code.
	fc.mu.Lock()
	approved := fc.approved
	pubKey := fc.publicKey
	fc.mu.Unlock()
	if !strings.Contains(string(approved), `"deviceCode":"DEV-CODE-123"`) || !strings.Contains(string(approved), `"payload"`) {
		t.Fatalf("approval body = %s", approved)
	}
	if pubKey != policy.EncodeBase64URL(machine.Ed25519Public()) {
		t.Fatal("the enrollment carried a different machine key")
	}
	if len(ssh.commands) != 6 {
		t.Fatalf("remote commands = %d, want platform, hash, upload, install, identity, genesis", len(ssh.commands))
	}
	_ = core.ErrClockSkew
}

func TestEnrollSSHRejectsBadTarget(t *testing.T) {
	_, _, api, key, _, _ := newFixtures(t)
	_, err := enrollSSH(context.Background(), &fakeSSH{t: t}, api, key, "-oProxyCommand=evil", "x", "PERSONAL", "", time.Now)
	if err == nil {
		t.Fatal("an option-like SSH target was accepted")
	}
}

func TestDeviceKeyPersistsAcrossLoads(t *testing.T) {
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	t.Setenv("HSULAB_CREDENTIAL_STORE", "file")
	a, err := loadDeviceKey("https://portal.hsulab.net")
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadDeviceKey("https://portal.hsulab.net")
	if err != nil {
		t.Fatal(err)
	}
	if a.KeyID() != b.KeyID() {
		t.Fatal("device key changed between loads")
	}
	if _, err := base64.RawURLEncoding.DecodeString(policy.EncodeBase64URL([]byte{1})); err != nil {
		t.Fatal(err)
	}
}

// testUserID is the Connect user that owns the test device chain.
const testUserID = "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60"

// setChain makes the fake Connect report key as the root of testUserID's chain, with the root link
// signed by key itself, as the real GET /device-keys returns it.
func (f *fakeConnect) setChain(t *testing.T, key *deviceKey) {
	t.Helper()
	pinned, err := key.Pinned()
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: testUserID, ChainSeq: 0,
		NewKey:   pinned.Ref("laptop"),
		NoiseKey: policy.EncodeBase64URL(make([]byte, 32)), Label: "laptop",
	}
	env, err := key.Sign(link)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	f.chain = `{"userId":"` + testUserID + `","chainRootKeyId":"` + pinned.ID + `","links":[` + string(raw) + `],"items":[{"id":"` +
		"00000000-0000-4000-8000-000000000001" + `","kind":"CLI","label":"laptop","chainSeq":0,` +
		`"publicKey":"` + policy.EncodeBase64URL(pinned.Public) + `","createdAt":"2026-11-29T00:00:00Z",` +
		`"proofLength":1}]}`
}

// The genesis names the approving user as owner, and the approval carries the MACHINE device link
// that chains the machine key and its Noise key onto that user's chain.
func TestEnrollSSHGenesisOwnerAndMachineLink(t *testing.T) {
	fc, _, api, key, st, machine := newFixtures(t)
	ssh := &fakeSSH{t: t, store: st, identity: localapi.Identity{
		MachineKeyID: machine.KeyID(),
		Ed25519:      policy.EncodeBase64URL(machine.Ed25519Public()),
		X25519:       policy.EncodeBase64URL(machine.X25519Public()),
	}}
	if _, err := enrollSSH(context.Background(), ssh, api, key, "ops@gpu1.example.edu", "gpu1", "PERSONAL", "", time.Now); err != nil {
		t.Fatalf("enrollSSH: %v", err)
	}
	doc, err := st.Policy()
	if err != nil {
		t.Fatal(err)
	}
	if doc.OwnerUserID != testUserID {
		t.Fatalf("ownerUserId = %q, want the approving user", doc.OwnerUserID)
	}
	fc.mu.Lock()
	var body struct {
		Approval policy.Envelope `json:"approval"`
	}
	err = json.Unmarshal(fc.approved, &body)
	fc.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := key.Pinned()
	if err != nil {
		t.Fatal(err)
	}
	// One signature by the CLI device key covers the genesis and the MACHINE link (PROTOCOL.md 12.1a).
	ap, err := (policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}).AcceptApproval(
		body.Approval, []policy.SignerChain{{UserID: testUserID, RootKeyID: pinned.ID}}, nil, time.Now())
	if err != nil {
		t.Fatalf("approval bundle does not verify: %v", err)
	}
	link := ap.MachineLink
	if link.Kind != policy.KindMachine || link.UserID != testUserID || link.ChainSeq != 1 || link.NewKey.PublicKey != policy.EncodeBase64URL(machine.Ed25519Public()) {
		t.Fatalf("machine link = %+v", link)
	}
	if link.NoiseKey != policy.EncodeBase64URL(machine.X25519Public()) {
		t.Fatal("machine link carries another Noise key")
	}
	if ap.Genesis.OwnerUserID != testUserID {
		t.Fatalf("genesis owner %q", ap.Genesis.OwnerUserID)
	}
}

func TestEnrollDeviceShowsCodeAndReportsPendingGenesis(t *testing.T) {
	fc, _, api, _, _, machine := newFixtures(t)
	var shown []string
	show := func(url, code string) error {
		shown = append(shown, url, code)
		return nil
	}
	var out bytes.Buffer
	res, err := enrollDevice(context.Background(), api, policy.EncodeBase64URL(machine.Ed25519Public()), policy.EncodeBase64URL(machine.X25519Public()), "gpu1", "PERSONAL", "", &out, show, time.Millisecond,
		func(string) error { return nil }, func(context.Context, []policy.SignerChain, json.RawMessage, []policy.Envelope) error { return nil })
	var cliErr interface{ Error() string }
	if !errors.As(err, new(interface{ Error() string })) || err == nil {
		t.Fatalf("expected the pending-genesis error, got %v", err)
	}
	cliErr = err
	if !strings.Contains(cliErr.Error(), "核准") {
		t.Fatalf("error = %v", cliErr)
	}
	if !res.registered {
		t.Fatal("Connect holds the approved machine, and the result does not say so")
	}
	if len(shown) != 2 || shown[1] != "ABCDE-FGHJK" {
		t.Fatalf("shown = %v", shown)
	}
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if fc.polls < 2 {
		t.Fatalf("polls = %d", fc.polls)
	}
	if !strings.Contains(out.String(), "已在 Portal 核准") {
		t.Fatalf("output = %q", out.String())
	}
}

// flakyIdentitySSH answers the identity read with an error for the first failures calls, as a daemon that
// has just been installed does before its socket exists.
type flakyIdentitySSH struct {
	*fakeSSH
	failures int
	reads    int
}

func (f *flakyIdentitySSH) Run(ctx context.Context, target, command string, stdin []byte, tty bool) ([]byte, error) {
	if command == remoteIdentity {
		f.reads++
		if f.reads <= f.failures {
			return nil, errors.New("daemon_not_running")
		}
	}
	return f.fakeSSH.Run(ctx, target, command, stdin, tty)
}

func TestIdentityReadWaitsForAFreshlyInstalledDaemon(t *testing.T) {
	prevTries, prevStep := identityWaitTries, identityWaitStep
	identityWaitTries, identityWaitStep = 5, time.Millisecond
	t.Cleanup(func() { identityWaitTries, identityWaitStep = prevTries, prevStep })
	ssh := &flakyIdentitySSH{fakeSSH: &fakeSSH{t: t, identity: localapi.Identity{MachineKeyID: "k"}}, failures: 3}
	raw, err := readIdentityWhenReady(context.Background(), ssh, "root@machine-a")
	if err != nil {
		t.Fatalf("a daemon that comes up after three tries must be read: %v", err)
	}
	var id localapi.Identity
	if err := json.Unmarshal(raw, &id); err != nil || id.MachineKeyID != "k" || ssh.reads != 4 {
		t.Fatalf("reads %d, identity %+v, err %v", ssh.reads, id, err)
	}
}

func TestIdentityReadGivesUpWithTheLastError(t *testing.T) {
	prevTries, prevStep := identityWaitTries, identityWaitStep
	identityWaitTries, identityWaitStep = 3, time.Millisecond
	t.Cleanup(func() { identityWaitTries, identityWaitStep = prevTries, prevStep })
	ssh := &flakyIdentitySSH{fakeSSH: &fakeSSH{t: t}, failures: 100}
	if _, err := readIdentityWhenReady(context.Background(), ssh, "root@machine-a"); err == nil {
		t.Fatal("a daemon that never answers must fail, not hang")
	}
	if ssh.reads != 3 {
		t.Fatalf("reads %d, want 3", ssh.reads)
	}
}

// TestEnrollThisComputerWithoutAnSSHTarget: the local path (this computer, through the sudo runner) enrolls with no
// SSH target. The target check must not reject the empty target, which the walk found as "--ssh must be user@host".
func TestEnrollThisComputerWithoutAnSSHTarget(t *testing.T) {
	fc, _, api, key, st, machine := newFixtures(t)
	_ = fc
	local := &fakeSSH{t: t, store: st, identity: localapi.Identity{
		MachineKeyID: machine.KeyID(),
		Ed25519:      policy.EncodeBase64URL(machine.Ed25519Public()),
		X25519:       policy.EncodeBase64URL(machine.X25519Public()),
	}}
	res, err := enrollSSH(context.Background(), local, api, key, "", "laptop", "PERSONAL", "", time.Now)
	if err != nil {
		t.Fatalf("enrolling this computer with no SSH target must work: %v", err)
	}
	if res.MachineID != testMachineID || !res.installed {
		t.Fatalf("result %+v", res)
	}
	for _, cmd := range local.commands {
		if strings.Contains(cmd, "hostname") {
			t.Errorf("this computer must not read a remote host name: %q", cmd)
		}
	}
}

// A remote install copies the verified binary of this exact version for the machine's platform, then installs it
// with sudo. No script is fetched from a branch, and no shell pipe runs remote code.
func TestRemoteInstallCopiesVerifiedBinaryInOrder(t *testing.T) {
	_, _, api, key, st, machine := newFixtures(t)
	var gotOS, gotArch string
	prev := fetchRemoteBinary
	fetchRemoteBinary = func(_ context.Context, goos, goarch string) ([]byte, error) {
		gotOS, gotArch = goos, goarch
		return fakeRemoteBinary, nil
	}
	t.Cleanup(func() { fetchRemoteBinary = prev })
	ssh := &fakeSSH{t: t, store: st, identity: localapi.Identity{
		MachineKeyID: machine.KeyID(),
		Ed25519:      policy.EncodeBase64URL(machine.Ed25519Public()),
		X25519:       policy.EncodeBase64URL(machine.X25519Public()),
	}}
	if _, err := enrollSSH(context.Background(), ssh, api, key, "ops@gpu1.example.edu", "gpu1", "PERSONAL", "", time.Now); err != nil {
		t.Fatalf("enrollSSH: %v", err)
	}
	if gotOS != "linux" || gotArch != "amd64" {
		t.Fatalf("fetched %s/%s, want linux/amd64 (the explicit remote platform)", gotOS, gotArch)
	}
	if !bytes.Equal(ssh.uploaded, fakeRemoteBinary) {
		t.Fatalf("uploaded %q, want the verified binary", ssh.uploaded)
	}
	var order []string
	for _, c := range ssh.commands {
		switch {
		case c == remotePlatform:
			order = append(order, "platform")
		case c == remoteHash:
			order = append(order, "hash")
		case c == remoteUpload:
			order = append(order, "upload")
		case strings.Contains(c, "daemon install"):
			order = append(order, "install")
		}
	}
	if strings.Join(order, " ") != "platform hash upload install" {
		t.Fatalf("steps = %v, want platform hash upload install", order)
	}
	for _, c := range ssh.commands {
		for _, banned := range []string{"curl", "install.sh", "/main/", "raw.githubusercontent"} {
			if strings.Contains(c, banned) {
				t.Fatalf("remote command %q fetches code (%s)", c, banned)
			}
		}
		if pipedToShell.MatchString(c) {
			t.Fatalf("remote command %q pipes into a shell", c)
		}
	}
}

func TestParsePlatform(t *testing.T) {
	cases := map[string][2]string{
		"Linux\nx86_64\n": {"linux", "amd64"},
		"Darwin\narm64\n": {"darwin", "arm64"},
		"Linux aarch64":   {"linux", "arm64"},
	}
	for in, want := range cases {
		goos, goarch, err := parsePlatform(in)
		if err != nil || goos != want[0] || goarch != want[1] {
			t.Errorf("parsePlatform(%q) = %s/%s, %v; want %s/%s", in, goos, goarch, err, want[0], want[1])
		}
	}
	for _, bad := range []string{"", "FreeBSD\namd64", "Linux\nsparc", "Linux"} {
		if _, _, err := parsePlatform(bad); err == nil {
			t.Errorf("parsePlatform(%q) accepted", bad)
		}
	}
}

// A development build has no release to take the binary from: the install stops before anything is copied.
func TestDevelopmentBuildCannotInstallRemotely(t *testing.T) {
	prevVersion := build.Version
	build.Version = "dev"
	t.Cleanup(func() { build.Version = prevVersion })
	_, err := fetchRemoteBinary(context.Background(), "linux", "amd64")
	if err == nil {
		t.Fatal("a development build fetched a remote binary")
	}
}

// installBinaryWorld is an SSH enrollment whose remote hash, running binary and verified release are chosen by the
// test. It reports the fetches, the copies and whether the remote install ran.
type installBinaryWorld struct {
	ssh      *fakeSSH
	fetches  int
	fetchErr error
}

func newInstallBinaryWorld(t *testing.T, remoteHash string, verified []byte) *installBinaryWorld {
	t.Helper()
	_, _, _, _, st, machine := newFixtures(t)
	w := &installBinaryWorld{ssh: &fakeSSH{t: t, store: st, remoteHashOut: remoteHash, identity: localapi.Identity{
		MachineKeyID: machine.KeyID(),
		Ed25519:      policy.EncodeBase64URL(machine.Ed25519Public()),
		X25519:       policy.EncodeBase64URL(machine.X25519Public()),
	}}}
	prevFetch, prevRunning := fetchRemoteBinary, runningBinary
	fetchRemoteBinary = func(context.Context, string, string) ([]byte, error) {
		w.fetches++
		return verified, w.fetchErr
	}
	t.Cleanup(func() { fetchRemoteBinary, runningBinary = prevFetch, prevRunning })
	return w
}

// installedOn runs only the upload-and-install part of the enrollment.
func (w *installBinaryWorld) run(t *testing.T) error {
	t.Helper()
	return installBinary(context.Background(), w.ssh, "ops@gpu1.example.edu")
}

func (w *installBinaryWorld) ranInstall() bool {
	for _, c := range w.ssh.commands {
		if strings.Contains(c, "daemon install") {
			return true
		}
	}
	return false
}

// The remote already has this running release binary: nothing is downloaded or copied.
func TestRemoteSameAsRunningReleaseSkipsNetworkAndCopy(t *testing.T) {
	own := []byte("RUNNING-RELEASE")
	w := newInstallBinaryWorld(t, sha256Hex(own), []byte("UNUSED"))
	w.ssh.platform = samePlatformRemote(t)
	prevVersion := build.Version
	build.Version = "v9.9.9"
	t.Cleanup(func() { build.Version = prevVersion })
	runningBinary = func() (string, error) {
		p := filepath.Join(t.TempDir(), "hsulab")
		if err := os.WriteFile(p, own, 0o600); err != nil {
			t.Fatal(err)
		}
		return p, nil
	}
	if err := w.run(t); err != nil {
		t.Fatal(err)
	}
	if w.fetches != 0 || w.ssh.uploaded != nil || !w.ranInstall() {
		t.Fatalf("fetches=%d uploaded=%v install=%v; want no download, no copy, install", w.fetches, w.ssh.uploaded != nil, w.ranInstall())
	}
}

// A development build may reuse a remote copy that is byte-identical to it: no bytes are installed that were not
// already there. Nothing is downloaded or copied.
func TestDevelopmentBinaryReusedWhenRemoteIsIdentical(t *testing.T) {
	own := []byte("DEV-BUILD")
	w := newInstallBinaryWorld(t, sha256Hex(own), fakeRemoteBinary)
	w.ssh.platform = samePlatformRemote(t)
	prevVersion := build.Version
	build.Version = "dev"
	t.Cleanup(func() { build.Version = prevVersion })
	runningBinary = func() (string, error) {
		p := filepath.Join(t.TempDir(), "hsulab")
		if err := os.WriteFile(p, own, 0o600); err != nil {
			t.Fatal(err)
		}
		return p, nil
	}
	if err := w.run(t); err != nil {
		t.Fatalf("identical remote binary refused for a dev build: %v", err)
	}
	if w.fetches != 0 || w.ssh.uploaded != nil || !w.ranInstall() {
		t.Fatalf("fetches=%d uploaded=%v install=%v; want reuse with no download and no copy", w.fetches, w.ssh.uploaded != nil, w.ranInstall())
	}
}

// A development build with a different (or missing) remote binary never downloads or copies: a zh-Hant refusal, and
// nothing is installed.
func TestDevelopmentBuildNeverCopiesToRemote(t *testing.T) {
	for name, remote := range map[string]string{"different": sha256Hex([]byte("OTHER")), "missing": ""} {
		t.Run(name, func(t *testing.T) {
			w := newInstallBinaryWorld(t, remote, fakeRemoteBinary)
			prevVersion := build.Version
			build.Version = "dev"
			t.Cleanup(func() { build.Version = prevVersion })
			runningBinary = func() (string, error) {
				p := filepath.Join(t.TempDir(), "hsulab")
				if err := os.WriteFile(p, []byte("DEV-BUILD"), 0o600); err != nil {
					t.Fatal(err)
				}
				return p, nil
			}
			err := w.run(t)
			var ce *clierr.Error
			if !errors.As(err, &ce) || ce.Code != "dev_build_no_copy" || !strings.Contains(ce.Message, "開發版") {
				t.Fatalf("err = %v, want the zh-Hant dev_build_no_copy refusal", err)
			}
			if w.fetches != 0 || w.ssh.uploaded != nil || w.ranInstall() {
				t.Fatalf("fetches=%d uploaded=%v install=%v; a dev build must not download, copy or install", w.fetches, w.ssh.uploaded != nil, w.ranInstall())
			}
		})
	}
}

// The remote has the verified release binary already: it is verified (fetched) but not copied again.
func TestRemoteHasVerifiedBinarySkipsCopy(t *testing.T) {
	w := newInstallBinaryWorld(t, sha256Hex(fakeRemoteBinary), fakeRemoteBinary)
	prevVersion := build.Version
	build.Version = "v9.9.9"
	t.Cleanup(func() { build.Version = prevVersion })
	runningBinary = func() (string, error) { return "/nonexistent/hsulab", nil }
	if err := w.run(t); err != nil {
		t.Fatal(err)
	}
	if w.fetches != 1 || w.ssh.uploaded != nil || !w.ranInstall() {
		t.Fatalf("fetches=%d uploaded=%v install=%v; want a verified fetch, no copy, install", w.fetches, w.ssh.uploaded != nil, w.ranInstall())
	}
}

// A different or missing remote binary gets the verified bytes copied, then installed.
func TestMissingRemoteBinaryGetsVerifiedCopy(t *testing.T) {
	w := newInstallBinaryWorld(t, "", fakeRemoteBinary)
	prevVersion := build.Version
	build.Version = "v9.9.9"
	t.Cleanup(func() { build.Version = prevVersion })
	runningBinary = func() (string, error) { return "/nonexistent/hsulab", nil }
	if err := w.run(t); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(w.ssh.uploaded, fakeRemoteBinary) || !w.ranInstall() {
		t.Fatalf("uploaded %q install=%v; want the verified bytes copied and installed", w.ssh.uploaded, w.ranInstall())
	}
}

// When the verified download fails, nothing is copied and nothing is installed.
func TestFailedVerificationInstallsNothing(t *testing.T) {
	w := newInstallBinaryWorld(t, "", nil)
	w.fetchErr = errors.New("signature does not verify")
	prevVersion := build.Version
	build.Version = "v9.9.9"
	t.Cleanup(func() { build.Version = prevVersion })
	runningBinary = func() (string, error) { return "/nonexistent/hsulab", nil }
	if err := w.run(t); err == nil || w.ssh.uploaded != nil || w.ranInstall() {
		t.Fatalf("unverified bytes went on: err=%v uploaded=%v install=%v", err, w.ssh.uploaded != nil, w.ranInstall())
	}
}
