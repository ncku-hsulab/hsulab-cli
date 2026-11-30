package sshd

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func writeHostKeys(t *testing.T, root string) {
	t.Helper()
	dir := filepath.Join(root, "etc", "ssh")
	files := map[string]string{
		"ssh_host_ed25519_key.pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEKEYONE root@host\n",
		"ssh_host_rsa_key.pub":     "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQEXAMPLEKEYTWO root@host\n",
	}
	for name, body := range files {
		if err := writeFile(filepath.Join(dir, name), []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
}

func machineKey(t *testing.T) (policy.PinnedKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := policy.NewEd25519Key(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pk, priv
}

func TestHostKeyReportIsSignedByTheMachineKey(t *testing.T) {
	root := t.TempDir()
	writeHostKeys(t, root)
	key, priv := machineKey(t)
	hk, err := HostKeyReport(Paths{Root: root}, fxMachineID, key, priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(hk.Keys) != 2 || hk.Keys[0].Algorithm != "ssh-ed25519" || hk.Keys[1].Algorithm != "ssh-rsa" {
		t.Fatalf("keys = %+v", hk.Keys)
	}
	env, err := policy.DecodeEnvelope(hk.SignedDocument)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.AcceptHostKeys(env, key, policy.Verifier{})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if doc.MachineID != fxMachineID || len(doc.HostKeys) != 2 {
		t.Fatalf("document = %+v", doc)
	}

	// The same document under another key is refused.
	other, _ := machineKey(t)
	if _, err := policy.AcceptHostKeys(env, other, policy.Verifier{}); err == nil {
		t.Fatal("host keys verified under another machine key")
	}
}

func TestHostKeyReportNeedsKeys(t *testing.T) {
	key, priv := machineKey(t)
	if _, err := HostKeyReport(Paths{Root: t.TempDir()}, fxMachineID, key, priv, time.Now()); !errors.Is(err, ErrNoHostKeys) {
		t.Fatalf("no keys: %v", err)
	}
}
