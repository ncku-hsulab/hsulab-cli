package sshd

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
)

// flipPolicy turns Portal-certificate login off in the policy the mode reads.
type flipPolicy struct {
	inner Policy
	off   bool
}

func (f *flipPolicy) Policy() (policy.MachinePolicy, error) {
	doc, err := f.inner.Policy()
	if f.off {
		doc.SSH.PortalCert = false
	}
	return doc, err
}

func (f *flipPolicy) PortalCertDisabled() bool { return f.inner.PortalCertDisabled() }
func (f *flipPolicy) LoginAccounts(userID, rootKeyID string, sameName bool) []string {
	return f.inner.LoginAccounts(userID, rootKeyID, sameName)
}

func (f *flipPolicy) RevokedKeys(userIDs ...string) policy.Revocations {
	return f.inner.RevokedKeys(userIDs...)
}

func (f *flipPolicy) Admins() ([]policy.SignerChain, time.Time) { return f.inner.Admins() }

func (f *flipPolicy) IsAdmin(userID, rootKeyID string) bool {
	return f.inner.IsAdmin(userID, rootKeyID)
}

func (f *flipPolicy) IsLab() bool { return f.inner.IsLab() }

func (f *flipPolicy) OwnerActive(userID string) bool { return f.inner.OwnerActive(userID) }

func (f *flipPolicy) DirectoryFreshUntil() (time.Time, bool) { return f.inner.DirectoryFreshUntil() }

func (f *flipPolicy) Authorize(now time.Time, req policystore.Requester, kind policystore.Kind, target policystore.Target) policystore.Decision {
	return f.inner.Authorize(now, req, kind, target)
}

func testMode(t *testing.T, root string, p Policy, r Runner, goos string) (*Mode, *service.Ledger) {
	t.Helper()
	ledger := service.NewLedger(filepath.Join(t.TempDir(), "ledger.json"))
	m := NewMode(Options{
		Paths: Paths{Root: root}, GOOS: goos, Binary: "/usr/local/libexec/hsulabd/hsulab",
		Policy: p, Ledger: ledger, Runner: r,
		FetchCA: func(context.Context) ([]byte, error) { return caLine(), nil },
		Now:     time.Now,
	})
	return m, ledger
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

func effectiveOK(r *fakeRunner) {
	r.output["sshd -T"] = "port 22\ntrustedusercakeys " + CAFile + "\n"
}

func TestDropInAndHelperGolden(t *testing.T) {
	checkGolden(t, filepath.Join("testdata", "50-hsulab.conf.golden"), DropIn())
	checkGolden(t, filepath.Join("testdata", "principals-helper.golden"), HelperScript("/usr/local/libexec/hsulabd/hsulab"))
}

func TestReconcileInstallsValidatesReloadsAndRecords(t *testing.T) {
	w := newWorld(t, sshFixture, grantAlice)
	root := sshdRoot(t)
	r := newFakeRunner()
	effectiveOK(r)
	m, ledger := testMode(t, root, w.store, r, "linux")

	if err := m.Reconcile(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	p := Paths{Root: root}
	for _, f := range []string{p.DropIn(), p.CA(), p.Index(), p.Helper()} {
		if !fileExists(f) {
			t.Fatalf("%s not written", f)
		}
	}
	if got, _ := os.ReadFile(p.DropIn()); string(got) != string(DropIn()) {
		t.Fatalf("drop-in = %q", got)
	}
	if !r.called("sshd -t") || !r.called("systemctl reload ssh") {
		t.Fatalf("calls = %v", r.calls)
	}
	entries, _ := ledger.Entries()
	if len(entries) != 4 {
		t.Fatalf("ledger = %+v", entries)
	}

	// A second reconcile with the same policy changes nothing and runs no reload.
	r.calls = nil
	if err := m.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.called("systemctl reload ssh") {
		t.Fatal("reload ran for an unchanged drop-in")
	}
}

func TestFailedSshdTestRollsEverythingBack(t *testing.T) {
	w := newWorld(t, sshFixture, grantAlice)
	root := sshdRoot(t)
	r := newFakeRunner()
	r.fail["sshd -t"] = errors.New("bad directive")
	m, ledger := testMode(t, root, w.store, r, "linux")

	err := m.Reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), "sshd_config_invalid") {
		t.Fatalf("reconcile error = %v", err)
	}
	p := Paths{Root: root}
	for _, f := range []string{p.DropIn(), p.CA(), p.Index(), p.Helper()} {
		if fileExists(f) {
			t.Fatalf("%s left behind after a failed sshd -t", f)
		}
	}
	if entries, _ := ledger.Entries(); len(entries) != 0 {
		t.Fatalf("ledger after rollback = %+v", entries)
	}
	if r.called("systemctl reload ssh") {
		t.Fatal("reload ran after a failed validation")
	}
}

func TestDropInNotEffectiveIsRolledBack(t *testing.T) {
	w := newWorld(t, sshFixture, grantAlice)
	root := sshdRoot(t)
	r := newFakeRunner()
	r.output["sshd -T"] = "port 22\n" // the CA is not in effect: the Include is not active
	m, _ := testMode(t, root, w.store, r, "linux")
	if err := m.Reconcile(context.Background()); err == nil || !strings.Contains(err.Error(), "drop_in_not_effective") {
		t.Fatalf("reconcile error = %v", err)
	}
	if fileExists(Paths{Root: root}.DropIn()) {
		t.Fatal("drop-in left behind")
	}
}

func TestPolicyTurnedOffRemovesEverything(t *testing.T) {
	w := newWorld(t, sshFixture, grantAlice)
	root := sshdRoot(t)
	r := newFakeRunner()
	effectiveOK(r)
	flip := &flipPolicy{inner: w.store}
	m, ledger := testMode(t, root, flip, r, "linux")
	if err := m.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	flip.off = true
	if err := m.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	p := Paths{Root: root}
	for _, f := range []string{p.DropIn(), p.CA(), p.Index(), p.Helper()} {
		if fileExists(f) {
			t.Fatalf("%s still present after Portal-certificate login was turned off", f)
		}
	}
	if entries, _ := ledger.Entries(); len(entries) != 0 {
		t.Fatalf("ledger = %+v", entries)
	}
	if !r.called("systemctl reload ssh") {
		t.Fatal("sshd not reloaded after the drop-in was removed")
	}
}

func TestUnsupportedPlatformsAndMissingInclude(t *testing.T) {
	w := newWorld(t, sshFixture, grantAlice)

	root := sshdRoot(t)
	m, _ := testMode(t, root, w.store, newFakeRunner(), "windows")
	if err := m.Reconcile(context.Background()); !errors.Is(err, ErrPortalCertUnsupported) {
		t.Fatalf("windows: %v", err)
	}

	noInclude := t.TempDir()
	if err := writeFile(filepath.Join(noInclude, "etc", "ssh", "sshd_config"), []byte("Port 22\n")); err != nil {
		t.Fatal(err)
	}
	m, _ = testMode(t, noInclude, w.store, newFakeRunner(), "darwin")
	if err := m.Reconcile(context.Background()); !errors.Is(err, ErrPortalCertUnsupported) {
		t.Fatalf("no Include: %v", err)
	}
	if fileExists(Paths{Root: noInclude}.DropIn()) {
		t.Fatal("drop-in written without an Include")
	}
}
