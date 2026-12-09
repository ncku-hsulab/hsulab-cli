package sshd

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
)

// ErrPortalCertUnsupported means this platform cannot run Portal-certificate login with the
// principals command (Windows OpenSSH, or sshd_config without an Include for sshd_config.d). It is
// the user-approved fallback: key and password login through the tunnel still work.
var ErrPortalCertUnsupported = errors.New("portal_cert_unsupported")

// ErrNoHostKeys means no ssh_host_*_key.pub file exists yet.
var ErrNoHostKeys = errors.New("no_host_keys")

// Options wire the Portal-certificate mode. Every external effect goes through Runner or the
// file paths, so tests use a temporary Root and a fake Runner.
type Options struct {
	Paths  Paths
	GOOS   string
	Binary string // the hsulab binary the principals helper runs; empty means BinaryFile
	Policy Policy
	Ledger *service.Ledger
	Runner Runner
	// FetchCA downloads the Portal-certificate CA public key (GET /ssh/ca.pub). It is called only
	// when the CA file is missing.
	FetchCA func(ctx context.Context) ([]byte, error)
	// Tunnels publishes the open SSH tunnels the principals helper matches logins against. Nil
	// publishes nothing (Windows, where the principals mode is not used).
	Tunnels *TunnelTable
	Now     func() time.Time
	Log     *slog.Logger
}

// Mode turns Portal-certificate login on and off to match the signed policy (PROTOCOL section
// 8.7 and design 4.6). Each file it writes is recorded in the ledger, and turning the mode off or
// uninstalling removes all of them.
type Mode struct {
	o Options
}

// NewMode returns the mode for o. Missing options take production defaults.
func NewMode(o Options) *Mode {
	if o.Binary == "" {
		o.Binary = BinaryFile
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Mode{o: o}
}

// DropIn is the sshd drop-in. The paths are the production locations sshd reads, whatever the
// test root is. %C is the connection's two endpoints (OpenSSH passes sshd's own first, see ParseEndpoint):
// the principals helper uses it to find the hsulabd tunnel that carried the login (H3). An sshd that
// ignores %C leaves the helper without an endpoint, so it refuses every certificate login.
func DropIn() []byte {
	return []byte(fmt.Sprintf(`# Managed by hsulabd (HsuLab Connect). Removed when Portal-certificate login is turned off.
TrustedUserCAKeys %s
AuthorizedPrincipalsCommand %s %%u %%i %%C
AuthorizedPrincipalsCommandUser nobody
`, CAFile, HelperFile))
}

// HelperScript is the root-owned principals command. It runs the hsulab binary's hidden
// `connect ssh principals` subcommand with the login name, the certificate key ID and sshd's %C words.
// Every argument is passed on unchanged, so the subcommand sees a missing %C as a refusal.
func HelperScript(binary string) []byte {
	return []byte(`#!/bin/sh
# Managed by hsulabd. sshd runs this as nobody with the login name, the certificate key ID and the connection endpoint.
exec ` + binary + ` connect ssh principals "$@"
`)
}

// RefreshHelper rewrites an existing principals helper for this binary. hsulabd calls it at start, before anything
// else: a helper written by an earlier release names a command this binary may no longer have, and sshd would refuse
// every certificate login until the first reconcile. A missing helper is left missing (the mode is off).
func (m *Mode) RefreshHelper() (bool, error) {
	path := m.o.Paths.Helper()
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return writeIfChanged(path, HelperScript(m.o.Binary), 0o755)
}

// Reconcile applies the signed policy: it turns Portal-certificate login on (or refreshes it) when
// the policy enables it and the overlay does not reduce it, and turns it off otherwise. It is
// idempotent and safe to call after every policy, revocation or reduction change.
func (m *Mode) Reconcile(ctx context.Context) error {
	if _, err := m.o.Policy.Policy(); err != nil {
		return nil //nolint:nilerr // no policy is accepted yet, so there is nothing to apply
	}
	idx, err := BuildIndex(m.o.Policy, m.o.Now())
	if err != nil {
		return err
	}
	if !idx.Enabled {
		return m.Disable(ctx)
	}
	if err := m.supported(); err != nil {
		return err
	}
	// Files this run creates are removed again when the drop-in cannot be installed, so a failed
	// attempt leaves no trace. Files that already existed are never removed here.
	var created []string
	aux := []string{m.o.Paths.CA(), m.o.Paths.Helper(), m.o.Paths.Index()}
	if m.o.Tunnels != nil {
		aux = append(aux, m.o.Paths.Tunnels())
	}
	for _, p := range aux {
		if _, err := os.Stat(p); errors.Is(err, fs.ErrNotExist) {
			created = append(created, p)
		}
	}
	undo := func(cause error) error {
		for _, p := range created {
			_ = os.Remove(p)
		}
		// Publishing stops with the file it created, so no tunnel writes a file the mode no longer owns.
		if m.o.Tunnels != nil && slices.Contains(created, m.o.Paths.Tunnels()) {
			_ = m.o.Tunnels.SetActive(false)
		}
		return cause
	}
	if err := m.ensureCA(ctx); err != nil {
		return undo(err)
	}
	if _, err := writeIfChanged(m.o.Paths.Helper(), HelperScript(m.o.Binary), 0o755); err != nil {
		return undo(err)
	}
	if _, err := WriteIndex(m.o.Paths.Index(), idx); err != nil {
		return undo(err)
	}
	// The tunnel table is published before the drop-in that checks it, so a login through a live tunnel
	// never meets a drop-in that finds no table.
	if m.o.Tunnels != nil {
		if err := m.o.Tunnels.SetActive(true); err != nil {
			return undo(err)
		}
	}
	if err := m.installDropIn(ctx); err != nil {
		return undo(err)
	}
	return m.recordFiles(aux...)
}

// supported checks that this platform can use the principals command.
func (m *Mode) supported() error {
	if m.o.GOOS == "windows" {
		// Windows OpenSSH is not verified for AuthorizedPrincipalsCommand (design O4), so the mode
		// is reported unavailable there.
		return ErrPortalCertUnsupported
	}
	data, err := os.ReadFile(m.o.Paths.SSHDConfig())
	if err != nil {
		return ErrPortalCertUnsupported
	}
	for _, line := range strings.Split(string(data), "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(l, "include") && strings.Contains(l, "sshd_config.d") {
			return nil
		}
	}
	return ErrPortalCertUnsupported
}

// ensureCA fetches the CA public key when the file is missing.
func (m *Mode) ensureCA(ctx context.Context) error {
	if _, err := os.Stat(m.o.Paths.CA()); err == nil {
		return nil
	}
	if m.o.FetchCA == nil {
		return errors.New("ca_unavailable")
	}
	ca, err := m.o.FetchCA(ctx)
	if err != nil {
		return fmt.Errorf("ca_unavailable: %w", err)
	}
	if _, err := writeIfChanged(m.o.Paths.CA(), ca, 0o644); err != nil {
		return err
	}
	return nil
}

// installDropIn writes the drop-in, validates the whole configuration with sshd -t and checks with
// sshd -T that the CA is in effect. Any failure restores the previous state. A successful change
// reloads sshd on Linux; macOS starts a new sshd per connection through launchd.
func (m *Mode) installDropIn(ctx context.Context) error {
	path := m.o.Paths.DropIn()
	desired := DropIn()
	prev, readErr := os.ReadFile(path)
	if readErr == nil && string(prev) == string(desired) {
		return nil
	}
	existed := readErr == nil
	if err := writeFile(path, desired); err != nil {
		return err
	}
	rollback := func(cause error) error {
		if existed {
			_ = writeFile(path, prev)
		} else {
			_ = os.Remove(path)
		}
		return cause
	}
	if err := m.o.Runner.Run(ctx, sshdBinary, "-t"); err != nil {
		return rollback(fmt.Errorf("sshd_config_invalid: %w", err))
	}
	effective, err := m.o.Runner.Output(ctx, sshdBinary, "-T")
	if err != nil || !strings.Contains(strings.ToLower(string(effective)), "trustedusercakeys "+strings.ToLower(CAFile)) {
		return rollback(errors.New("drop_in_not_effective"))
	}
	if m.o.GOOS == "linux" {
		if err := m.reload(ctx); err != nil {
			return rollback(err)
		}
	}
	return m.o.Ledger.Add(service.LedgerEntry{Kind: service.KindFile, Path: path})
}

// reload asks systemd to reread sshd's configuration. The unit is "ssh" on Debian-family systems
// and "sshd" elsewhere.
func (m *Mode) reload(ctx context.Context) error {
	var last error
	for _, unit := range []string{"ssh", "sshd"} {
		if err := m.o.Runner.Run(ctx, "systemctl", "reload", unit); err == nil {
			return nil
		} else {
			last = err
		}
	}
	return fmt.Errorf("sshd_reload_failed: %w", last)
}

// Disable removes every file Portal-certificate mode created and reloads sshd if the drop-in was
// among them. The index is removed first, so the helper refuses every login even if the reload
// fails.
func (m *Mode) Disable(ctx context.Context) error {
	entries, err := m.o.Ledger.Entries()
	if err != nil {
		return err
	}
	order := []string{m.o.Paths.Index(), m.o.Paths.Tunnels(), m.o.Paths.Helper(), m.o.Paths.CA(), m.o.Paths.DropIn()}
	if m.o.Tunnels != nil {
		_ = m.o.Tunnels.SetActive(false)
	}
	var mine []service.LedgerEntry
	for _, p := range order {
		for _, e := range entries {
			if e.Kind == service.KindFile && e.Path == p {
				mine = append(mine, e)
			}
		}
	}
	if len(mine) == 0 {
		return nil
	}
	dropInRemoved := false
	for _, e := range mine {
		if err := os.Remove(e.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if e.Path == m.o.Paths.DropIn() {
			dropInRemoved = true
		}
		if err := m.o.Ledger.Drop(e); err != nil {
			return err
		}
	}
	if dropInRemoved && m.o.GOOS == "linux" {
		return m.reload(ctx)
	}
	return nil
}

// recordFiles records paths the mode wrote, once each.
func (m *Mode) recordFiles(paths ...string) error {
	entries, err := m.o.Ledger.Entries()
	if err != nil {
		return err
	}
	var add []service.LedgerEntry
	for _, p := range paths {
		known := false
		for _, e := range entries {
			if e.Kind == service.KindFile && e.Path == p {
				known = true
			}
		}
		if !known {
			add = append(add, service.LedgerEntry{Kind: service.KindFile, Path: p})
		}
	}
	if len(add) == 0 {
		return nil
	}
	return m.o.Ledger.Add(add...)
}

// sshdBinary is the sshd executable used for validation.
const sshdBinary = "sshd"

// writeFile writes a system file with mode 0644, creating parent directories.
func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // sshd and its helper must traverse these system directories
		return err
	}
	return os.WriteFile(path, data, 0o644) //nolint:gosec // the path is one of the fixed system locations of this package
}

// HostKeyReport reads the public SSH host keys and returns the report sent on the control stream:
// the hsulab.host-keys/1 document, signed by the machine key so the relay cannot forge it. Clients
// pin these keys in known_hosts (PROTOCOL section 3.5.5).
func HostKeyReport(paths Paths, machineID string, key policy.PinnedKey, priv ed25519.PrivateKey, now time.Time) (*controlv1.HostKeys, error) {
	files, err := filepath.Glob(paths.HostKeyGlob())
	if err != nil {
		return nil, err
	}
	var entries []policy.HostKeyEntry
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		fields := strings.Fields(string(data))
		if len(fields) < 2 {
			continue
		}
		entries = append(entries, policy.HostKeyEntry{Algorithm: fields[0], PublicKey: fields[0] + " " + fields[1]})
	}
	if len(entries) == 0 {
		return nil, ErrNoHostKeys
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Algorithm < entries[j].Algorithm })
	doc := policy.HostKeys{Type: policy.TypeHostKeys, MachineID: machineID, IssuedAt: policy.NewTimestamp(now), HostKeys: entries}
	payload, err := jcs.Marshal(doc)
	if err != nil {
		return nil, err
	}
	sig, err := policy.SignEd25519(key, priv, payload)
	if err != nil {
		return nil, err
	}
	env := policy.NewEnvelope(payload, sig)
	if _, err := policy.AcceptHostKeys(env, key, policy.Verifier{}); err != nil {
		return nil, fmt.Errorf("host keys do not verify: %w", err)
	}
	canonical, err := env.Canonical()
	if err != nil {
		return nil, err
	}
	out := &controlv1.HostKeys{SignedDocument: canonical}
	for _, e := range entries {
		out.Keys = append(out.Keys, &controlv1.HostKeys_HostKey{Algorithm: e.Algorithm, PublicKey: e.PublicKey})
	}
	return out, nil
}
