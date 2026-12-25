package sshd

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

func TestBuildIndexFromVerifiedPolicy(t *testing.T) {
	w := newWorld(t, sshFixture, grantAlice)
	idx, err := BuildIndex(w.store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !idx.Enabled {
		t.Fatal("index disabled for an enabled machine")
	}
	var sawOwner, sawGrant bool
	for _, e := range idx.Entries {
		switch e.GrantID {
		case policystore.GrantOwner:
			sawOwner = e.UserID == w.owner.userID && len(e.Accounts) == 2
		case fxGrantID:
			sawGrant = e.UserID == w.owner.userID && e.DeviceKeyID == "" && len(e.Accounts) == 1 && e.Accounts[0] == "alice"
		}
	}
	if !sawOwner || !sawGrant {
		t.Fatalf("entries = %+v", idx.Entries)
	}
}

func TestBuildIndexDisabledWhenPortalCertIsOffOrReduced(t *testing.T) {
	off := newWorld(t, func(o owner) policy.SSHPolicy {
		s := sshOn(o)
		s.PortalCert = false
		return s
	}, grantAlice)
	if idx, _ := BuildIndex(off.store, time.Now()); idx.Enabled || len(idx.Entries) != 0 {
		t.Fatalf("portal cert off: %+v", idx)
	}

	on := newWorld(t, sshFixture, grantAlice)
	if _, err := on.store.ApplyReductions([]policystore.Reduction{{Seq: 1, Kind: "disable_portal_cert", ServerTime: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	if idx, _ := BuildIndex(on.store, time.Now()); idx.Enabled {
		t.Fatal("reduced Portal-certificate login still enabled")
	}
}

func TestBuildIndexDropsRevokedGrant(t *testing.T) {
	w := newWorld(t, sshFixture, grantAlice)
	if _, err := w.store.ApplyRevocations([]policystore.Revocation{{Seq: 1, Kind: "grant", GrantID: fxGrantID}}); err != nil {
		t.Fatal(err)
	}
	idx, _ := BuildIndex(w.store, time.Now())
	for _, e := range idx.Entries {
		if e.GrantID == fxGrantID {
			t.Fatalf("revoked grant still indexed: %+v", e)
		}
	}
}

// synthetic index for the helper's decision table.
// testRoot is the chain root of the test index entries and of the tunnels that carry their logins.
const testRoot = "sha256:root-alice"

func testIndex(enabled bool) Index {
	user := "11111111-1111-4111-8111-111111111111"
	device := "sha256:" + "aa"
	return Index{Version: IndexVersion, Enabled: enabled, Entries: []IndexEntry{
		{GrantID: "g-active", UserID: user, RootKeyID: testRoot, Accounts: []string{"alice"}},
		{GrantID: "g-device", UserID: user, RootKeyID: testRoot, DeviceKeyID: device, Accounts: []string{"alice"}},
		{GrantID: "g-expired", UserID: user, RootKeyID: testRoot, Accounts: []string{"alice"}, ValidBefore: "2020-01-01T00:00:00Z"},
		{GrantID: "g-owner", UserID: user, RootKeyID: testRoot, Accounts: []string{"bob"}},
	}}
}

// carrierFor is the tunnel a certificate login names: hsulabd verified the requester of that key, in
// that chain root, through the grant the key names. The tests use it when the tunnel is not the subject.
func carrierFor(keyID, root, login string) Carrier {
	parts := strings.SplitN(keyID, ":", 3)
	if len(parts) < 2 {
		return Carrier{Reason: ReasonNoTunnel}
	}
	// The tunnel carries the device key of the certificate (the third part), as hsulabd records it.
	entry := TunnelEntry{UserID: parts[0], GrantID: parts[1], RootKeyID: root, Account: login}
	if len(parts) == 3 {
		entry.DeviceKeyID = parts[2]
	}
	return Carrier{Entry: entry}
}

func TestDecideIsDeterministic(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	user := "11111111-1111-4111-8111-111111111111"
	device := "sha256:aa"
	idx := testIndex(true)
	cases := []struct {
		name, key, login, code string
		idx                    Index
		accounts               []string
	}{
		{"active", user + ":g-active:" + device, "alice", ReasonActive, idx, []string{"alice"}},
		{"wrong account", user + ":g-active:" + device, "root", ReasonWrongAccount, idx, nil},
		{"revoked or unknown grant", user + ":g-gone:" + device, "alice", ReasonUnknownGrant, idx, nil},
		{"other person", "22222222-2222-4222-8222-222222222222:g-active:" + device, "alice", ReasonUnknownGrant, idx, nil},
		{"device mismatch", user + ":g-device:sha256:bb", "alice", ReasonDeviceMismatch, idx, nil},
		{"device match", user + ":g-device:" + device, "alice", ReasonActive, idx, []string{"alice"}},
		{"expired", user + ":g-expired:" + device, "alice", ReasonExpired, idx, nil},
		{"reduced or off", user + ":g-active:" + device, "alice", ReasonDisabled, testIndex(false), nil},
		{"bad key id", "nonsense", "alice", ReasonBadKeyID, idx, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			accounts, code := Decide(c.idx, c.key, c.login, now, carrierFor(c.key, testRoot, c.login))
			if code != c.code {
				t.Fatalf("code = %q, want %q", code, c.code)
			}
			if len(accounts) != len(c.accounts) || (len(accounts) == 1 && accounts[0] != c.accounts[0]) {
				t.Fatalf("accounts = %v, want %v", accounts, c.accounts)
			}
		})
	}
}

func TestRunPrincipalsPrintsOnlyAllowedAccounts(t *testing.T) {
	// The helper runs only where sshd runs it (Unix). Its liveness check for the tunnel table relies on
	// signal 0, which Windows does not support, so the table would always read as stale there.
	if runtime.GOOS == "windows" {
		t.Skip("the principals helper does not run on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "ssh_principals.json")
	if _, err := WriteIndex(path, testIndex(true)); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	tunnels := filepath.Join(dir, "ssh_tunnels.json")
	writeTestTunnels(t, tunnels, TunnelEntry{Client: clientEP, Server: serverEP, UserID: "11111111-1111-4111-8111-111111111111", GrantID: "g-active", Account: "alice", RootKeyID: testRoot, DeviceKeyID: "sha256:aa"})
	RunPrincipals(path, tunnels, "alice", "11111111-1111-4111-8111-111111111111:g-active:sha256:aa", clientWords, time.Now(), &out, &errOut)
	if out.String() != "alice\n" {
		t.Fatalf("stdout = %q", out.String())
	}
	if errOut.String() != "hsulabd-principals: active\n" {
		t.Fatalf("stderr = %q", errOut.String())
	}
	out.Reset()
	errOut.Reset()
	RunPrincipals(filepath.Join(dir, "missing.json"), tunnels, "alice", "x:y:z", clientWords, time.Now(), &out, &errOut)
	if out.Len() != 0 || errOut.String() != "hsulabd-principals: index_unavailable\n" {
		t.Fatalf("missing index: out=%q err=%q", out.String(), errOut.String())
	}
}

// A revoked device key is refused even for the owner's chain entry, which carries no device key.
func TestDecideRefusesRevokedDeviceKey(t *testing.T) {
	const dev = "sha256:0123456789abcdef"
	const user = "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60"
	idx := Index{
		Version: IndexVersion, Enabled: true,
		Entries:           []IndexEntry{{GrantID: policystore.GrantOwner, UserID: user, Accounts: []string{"alice"}}},
		RevokedDeviceKeys: policy.Revocations{user: {dev: {}}},
	}
	keyID := user + ":" + policystore.GrantOwner + ":" + dev
	if accounts, code := Decide(idx, keyID, "alice", time.Now(), carrierFor(keyID, "", "alice")); accounts != nil || code != ReasonDeviceRevoked {
		t.Fatalf("revoked device: accounts=%v code=%s", accounts, code)
	}
	// Another member's revocation of the same key does not count.
	idx.RevokedDeviceKeys = policy.Revocations{"0f0e0d0c-0b0a-4908-8706-050403020100": {dev: {}}}
	if accounts, code := Decide(idx, keyID, "alice", time.Now(), carrierFor(keyID, "", "alice")); len(accounts) != 1 || code != ReasonActive {
		t.Fatalf("live device refused: accounts=%v code=%s", accounts, code)
	}
}

// The index of a machine refuses the certificate of a key that its own member revoked, and of no other.
func TestIndexCarriesTheRevocationsByMember(t *testing.T) {
	for name, tc := range map[string]struct {
		user string // empty means the owner
		code string
	}{
		"revoked by the owner":  {code: ReasonDeviceRevoked},
		"revoked by a stranger": {user: "0f0e0d0c-0b0a-4908-8706-050403020100", code: ReasonActive},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, sshOn, func(owner) []policy.Grant { return []policy.Grant{} })
			user := tc.user
			if user == "" {
				user = w.owner.userID
			}
			if err := w.store.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: user, KeyID: w.deviceKeyID, RevokedAtChainSeq: 2, RevokedAtHeadHash: "head"}}); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			idx, err := BuildIndex(w.store, now)
			if err != nil {
				t.Fatal(err)
			}
			keyID := w.owner.userID + ":" + policystore.GrantOwner + ":" + w.deviceKeyID
			if _, code := Decide(idx, keyID, "alice", now, carrierFor(keyID, w.owner.pin.ID, "alice")); code != tc.code {
				t.Fatalf("code %s, want %s", code, tc.code)
			}
		})
	}
}

// A browser terminal's certificate names its terminal key as the device part (`<user>:<grant>:<terminalKeyId>`,
// PROTOCOL.md 12.8). The index treats it like any device key of that user: entries that bind no device accept
// it, a device-bound grant does not, and its revocation (a device_key feed item) refuses it.
func TestDecideTerminalKeyID(t *testing.T) {
	const terminal = "sha256:7e57000000000000000000000000000000000000000000000000000000000000"
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	user := "11111111-1111-4111-8111-111111111111"
	idx := testIndex(true)
	if accounts, code := Decide(idx, user+":g-active:"+terminal, "alice", now, carrierFor(user+":g-active:"+terminal, testRoot, "alice")); code != ReasonActive || len(accounts) != 1 {
		t.Fatalf("terminal key under a grant: %v %s", accounts, code)
	}
	if _, code := Decide(idx, user+":g-device:"+terminal, "alice", now, carrierFor(user+":g-device:"+terminal, testRoot, "alice")); code != ReasonDeviceMismatch {
		t.Fatalf("terminal key under a device-bound grant: %s", code)
	}
	idx.RevokedDeviceKeys = policy.Revocations{user: {terminal: {}}}
	if _, code := Decide(idx, user+":g-active:"+terminal, "alice", now, carrierFor(user+":g-active:"+terminal, testRoot, "alice")); code != ReasonDeviceRevoked {
		t.Fatalf("revoked terminal key: %s", code)
	}
}

// A device-bound grant admits only the tunnel of its own device: a tunnel from another device of the same chain is
// refused even when user, grant and root all match (L3).
func TestDecideRefusesTunnelFromAnotherDevice(t *testing.T) {
	const user = "11111111-1111-4111-8111-111111111111"
	const dev, other = "sha256:aa", "sha256:bb"
	idx := Index{
		Version: IndexVersion, Enabled: true,
		Entries: []IndexEntry{{GrantID: "g-active", UserID: user, DeviceKeyID: dev, RootKeyID: testRoot, Accounts: []string{"alice"}}},
	}
	keyID := user + ":g-active:" + dev
	now := time.Now()
	carrier := carrierFor(keyID, testRoot, "alice")
	if accounts, code := Decide(idx, keyID, "alice", now, carrier); len(accounts) != 1 || code != ReasonActive {
		t.Fatalf("own device refused: accounts=%v code=%s", accounts, code)
	}
	carrier.Entry.DeviceKeyID = other
	if accounts, code := Decide(idx, keyID, "alice", now, carrier); accounts != nil || code != ReasonTunnelDeviceMismatch {
		t.Fatalf("other device's tunnel: accounts=%v code=%s", accounts, code)
	}
}

// The index and the tunnel table name who may log in and who is connected: other local accounts cannot read them (L1).
func TestHelperFilesAreNotWorldReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no mode bits; the helper does not run there")
	}
	path := filepath.Join(t.TempDir(), "ssh_principals.json")
	mode := func() fs.FileMode {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	if _, err := WriteIndex(path, testIndex(true)); err != nil {
		t.Fatal(err)
	}
	if mode() != helperFileMode {
		t.Fatalf("index mode %v, want %v", mode(), helperFileMode)
	}
	// A file an older hsulabd left world-readable is restricted even when its content does not change.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteIndex(path, testIndex(true)); err != nil {
		t.Fatal(err)
	}
	if mode() != helperFileMode {
		t.Fatalf("unchanged index kept mode %v", mode())
	}
}
