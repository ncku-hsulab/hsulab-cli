package sshcmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sshd"
)

const machineID = "11111111-2222-4333-8444-555555555555"

func machineKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// signedHostKeys builds the document the way hsulabd does, with the given key and machine.
func signedHostKeys(t *testing.T, id string, pub ed25519.PublicKey, priv ed25519.PrivateKey) []byte {
	t.Helper()
	pk, err := policy.NewEd25519Key(pub)
	if err != nil {
		t.Fatal(err)
	}
	doc := policy.HostKeys{
		Type: policy.TypeHostKeys, MachineID: id, IssuedAt: policy.NewTimestamp(time.Now()),
		HostKeys: []policy.HostKeyEntry{{Algorithm: "ssh-ed25519", PublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLE"}},
	}
	payload, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(pk, priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	env, err := policy.NewEnvelope(payload, sig).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestMachineNameFromHost(t *testing.T) {
	if n, ok := MachineName("gpu1.ssh.hsulab.internal"); !ok || n != "gpu1" {
		t.Fatalf("gpu1 = %q, %v", n, ok)
	}
	for _, bad := range []string{"gpu1.hsulab.internal", "a.b.ssh.hsulab.internal", ".ssh.hsulab.internal", "example.com"} {
		if _, ok := MachineName(bad); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestVerifyHostKeysAcceptsTheMachineKeyOnly(t *testing.T) {
	pub, priv := machineKey(t)
	genesis := policy.KeyIDFor(pub)
	doc := signedHostKeys(t, machineID, pub, priv)

	keys, err := VerifyHostKeys(doc, machineID, pub, genesis)
	if err != nil || len(keys) != 1 {
		t.Fatalf("verify: %v, %v", keys, err)
	}

	// A bad signature is rejected.
	tampered := strings.Replace(string(doc), `"signature":"`, `"signature":"AAAA`, 1)
	if _, err := VerifyHostKeys([]byte(tampered), machineID, pub, genesis); err == nil {
		t.Fatal("tampered signature accepted")
	}
	// A key the genesis policy does not pin is rejected.
	otherPub, _ := machineKey(t)
	if _, err := VerifyHostKeys(doc, machineID, otherPub, genesis); err == nil {
		t.Fatal("another machine key accepted")
	}
	// A document for another machine is rejected.
	if _, err := VerifyHostKeys(doc, "99999999-2222-4333-8444-555555555555", pub, genesis); err == nil {
		t.Fatal("document for another machine accepted")
	}
	// No key known yet: nothing is trusted.
	if _, err := VerifyHostKeys(doc, machineID, nil, genesis); err == nil {
		t.Fatal("trusted without the machine key")
	}
}

func TestHostKeysFromTheDaemonVerifyHere(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc", "ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	line := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLE root@gpu1\n"
	if err := os.WriteFile(filepath.Join(root, "etc", "ssh", "ssh_host_ed25519_key.pub"), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	pub, priv := machineKey(t)
	pk, err := policy.NewEd25519Key(pub)
	if err != nil {
		t.Fatal(err)
	}
	hk, err := sshd.HostKeyReport(sshd.Paths{Root: root}, machineID, pk, priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	keys, err := VerifyHostKeys(hk.SignedDocument, machineID, pub, policy.KeyIDFor(pub))
	if err != nil {
		t.Fatalf("verify daemon report: %v", err)
	}
	if len(keys) != 1 || keys[0].PublicKey != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLE" {
		t.Fatalf("keys = %+v", keys)
	}
}

func TestRenderKnownHostsReplacesOnlyThisHost(t *testing.T) {
	existing := []byte("gpu2.ssh.hsulab.internal ssh-ed25519 OLD\ngpu1.ssh.hsulab.internal ssh-ed25519 STALE\n")
	keys := []policy.HostKeyEntry{{Algorithm: "ssh-ed25519", PublicKey: "ssh-ed25519 NEW"}}
	got := string(RenderKnownHosts(existing, "gpu1.ssh.hsulab.internal", keys))
	want := "gpu2.ssh.hsulab.internal ssh-ed25519 OLD\ngpu1.ssh.hsulab.internal ssh-ed25519 NEW\n"
	if got != want {
		t.Fatalf("known_hosts =\n%s", got)
	}
}
