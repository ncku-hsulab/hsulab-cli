package daemoncmd

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/build"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/commands"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/forward"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/inventory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/metrics"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sshd"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/updater"
)

// Verifier is the WebAuthn expectation of the production Portal (protocol Q7). A daemon installed for another
// Portal (a local development stack) carries that Portal's origin instead; see verifierFor.
var Verifier = policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}

// verifierFor returns the WebAuthn expectation for a Portal origin, stored at install. The RP ID is the origin's
// host (production: portal.hsulab.net), so a policy signed for another RP ID is refused by the policy store.
// An empty origin is production. Plain http is accepted only for a loopback host (a local development Portal).
// portalOriginOf is the Portal origin a daemon trusts: the configured one, or production when empty (the
// install contract; daemons enrolled before 0.1.25 never stored one).
func portalOriginOf(origin string) string {
	if origin == "" {
		return Verifier.Origins[0]
	}
	return origin
}

func verifierFor(origin string) (policy.Verifier, error) {
	if origin == "" {
		return Verifier, nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.User != nil {
		return policy.Verifier{}, fmt.Errorf("the Portal origin %q must be scheme://host[:port]", origin)
	}
	host := u.Hostname()
	switch u.Scheme {
	case "https":
	case "http":
		if host != "localhost" && host != "127.0.0.1" && host != "::1" && !strings.HasSuffix(host, ".localhost") {
			return policy.Verifier{}, fmt.Errorf("the Portal origin %q must use https (http is for localhost only)", origin)
		}
	default:
		return policy.Verifier{}, fmt.Errorf("the Portal origin %q must use https", origin)
	}
	return policy.Verifier{RPID: host, Origins: []string{u.Scheme + "://" + u.Host}}, nil
}

// newVerifier is the daemon's one verifier: every document and chain it checks goes through it. It judges time by the
// daemon's clock (session-key delegations, the high-risk window) and trusts the member keys Portal lists for the links
// Portal signs (PROTOCOL.md 12.36).
func newVerifier(origin string, portalKeys *directory.KeySet) (policy.Verifier, error) {
	v, err := verifierFor(origin)
	if err != nil {
		return policy.Verifier{}, err
	}
	v.Now, v.MemberKey = time.Now, portalKeys.MemberKey
	return v, nil
}

// runDaemon is the body of `hsulab daemon run`: it assembles the daemon and runs until ctx ends
// or a restart or removal is requested.
func runDaemon(ctx context.Context, h Host, layout service.Layout, log *slog.Logger) error {
	settings, err := core.OpenSettings(layout.SettingsPath())
	if err != nil {
		return err
	}
	ident, created, err := keys.Ensure(&keys.FileBackend{Path: layout.KeyPath(), CheckMode: h.GOOS != "windows", Secure: secureFile(h)})
	if err != nil {
		return err
	}
	if created {
		log.Info("created machine key", "keyId", ident.KeyID())
	}
	denyOnFail := func(err error) error {
		// Startup could not open state: refuse every certificate login before exiting (M-3).
		if werr := sshd.WriteDenyAll(sshd.Paths{Root: h.Root}, settings.Get().MachineID); werr != nil {
			log.Error("ssh deny-all index not written", "error", werr)
		}
		return err
	}
	// Before the policy store: the stored policy may rest on a chain with a link that Portal signed.
	portalKeys, err := directory.OpenKeySet(layout.PortalKeysPath())
	if err != nil {
		return denyOnFail(err)
	}
	verifier, err := newVerifier(settings.Get().PortalOrigin, portalKeys)
	if err != nil {
		return err
	}
	store, err := policystore.Open(layout.PolicyPath(), settings.Get().MachineID, ident.KeyID(), nil, verifier)
	if err != nil {
		return denyOnFail(err)
	}
	// The machine's own key may sign a version (a local reset-lock, PROTOCOL 12.1a). It is pinned here.
	if err := store.PinMachineKey(ident.Ed25519Public()); err != nil {
		return err
	}
	// Role and admin status come from Portal's verified directory snapshot. Until the relay delivers
	// one, the cache is empty and role grants fail closed.
	dirCache, err := directory.OpenCache(layout.DirectoryStatePath(), time.Now)
	if err != nil {
		return denyOnFail(err)
	}
	// Key revocations are checked with the verifier the policy store uses.
	dirCache.SetVerifier(verifier, log)
	// Portal's keys come from the Portal origin this machine was installed with, never from the relay (H2).
	keysClient := &http.Client{Timeout: time.Minute}
	fetchPortalKeys := func(ctx context.Context) (directory.PortalKeys, error) {
		return directory.FetchPortalKeys(ctx, keysClient, portalOriginOf(settings.Get().PortalOrigin))
	}
	store.SetDirectory(dirCache)
	configureMeshTrust(dirCache, portalKeys, store)
	dialer, err := newDialer(layout.StateDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// No directory snapshot within the first window after start is logged once (role grants stay closed until one arrives).
	go core.WarnNoSnapshot(ctx, dirCache, log, core.FirstSnapshotWindow, nil)
	restart := func() {
		log.Info("restart requested")
		cancel()
	}

	mgr, err := service.NewManager(layout, service.Host{Elevated: h.Elevated, Run: h.Run})
	if err != nil {
		return err
	}
	// The installed system follows this release: definition, command on PATH, legacy log and the owner's copy.
	reconcileInstall(ctx, layout, mgr, OwnerIdentity{Account: settings.Get().OwnerAccount, UID: settings.Get().OwnerUID}, log)
	ledger := service.NewLedger(layout.LedgerPath())
	accountsOps := newAccountOps(layout.StateDir, h.GOOS, ledger, store, verifier)
	up := updater.New(build.Version, &http.Client{Timeout: 10 * time.Minute})
	disp := &commands.Dispatcher{
		Updater:  up,
		Restart:  restart,
		Shutdown: cancel,
		Remover: commands.Remover{
			Ledger:    ledger,
			Uninstall: mgr.Backend.Uninstall,
			StateDir:  layout.StateDir,
		},
	}
	// The forward manager runs the local mounts and the target side of FORWARD streams. The owner
	// is read from settings on each stream, because genesis may come after the daemon starts.
	noiseKey, err := noise.KeypairFromPrivate(ident.X25519Private.Bytes())
	if err != nil {
		log.Error("daemon initialization failed", "stage", "machine identity")
		return err
	}
	// The SSH tunnel table is shared by the forward manager (which records each tunnel) and the
	// Portal-certificate mode (which publishes it for the principals helper). A file from an earlier
	// hsulabd process is emptied first.
	tunnels, err := sshd.NewTunnelTable(sshd.Paths{Root: h.Root}.Tunnels(), log)
	if err != nil {
		log.Error("daemon initialization failed", "stage", "SSH table")
		return err
	}
	if err := tunnels.Reset(); err != nil {
		log.Warn("ssh tunnel table reset", "error", err)
	}
	meshControl := newMeshController(ident, store, layout.StateDir, func() string { return settings.Get().MachineID }, tunnels, noiseKey)
	fwd, err := forward.NewManager(forward.Config{
		Mesh: meshControl,
		GOOS: h.GOOS, Root: h.Root, StateDir: layout.StateDir, Policy: store, Log: log,
		SSH:        sshd.Gate{Policy: store},
		SSHTunnels: tunnels,
		MachineID:  func() string { return settings.Get().MachineID },
		// A daemon-originated forward presents the machine's MACHINE link (genesis MachineProof):
		// the device is the machine key, and the requester is the owner.
		// A mount carries the owner's access: only the owner's account and root may use it (H3).
		LocalUserAllowed: func(uid int) bool { return uid == 0 || uid == settings.Get().OwnerUID },
		SelfFunc: func() forward.Self {
			cur := settings.Get()
			return forward.Self{UserID: cur.OwnerUserID, DeviceKeyID: ident.KeyID(), Noise: noiseKey, Proof: cur.MachineProof}
		},
	})
	if err != nil {
		log.Error("daemon initialization failed", "stage", "forward state")
		return err
	}
	if err := fwd.Recover(ctx); err != nil {
		log.Warn("forward recovery", "error", err)
	}
	go fwd.Run(ctx)

	// Portal-certificate SSH (design 4.6): reconciled at start and after every policy change.
	sshMode := sshModeFor(h, store, ledger, log, tunnels)
	// Synchronously, before the daemon serves anything: an earlier release's helper may call a removed command.
	if changed, err := sshMode.RefreshHelper(); err != nil {
		log.Warn("ssh principals helper", "error", err)
	} else if changed {
		log.Info("ssh principals helper rewritten for this version")
	}
	sshReconcile := func() {
		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		if err := sshMode.Reconcile(rctx); err != nil {
			log.Warn("ssh certificate mode", "error", err)
		}
	}
	go sshReconcile()
	// A healthy daemon rewrites the principals index every two minutes, so owner and administrator entries (which
	// carry a ValidBefore) stay usable. A stopped or unhealthy daemon stops rewriting, and the entries expire (M-3).
	go func() {
		ticker := time.NewTicker(2 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sshReconcile()
				// The directory must be refreshed from some source at least every ten minutes (M-2).
				if last, ok := dirCache.LastRefresh(); ok && time.Since(last) > 10*time.Minute {
					log.Warn("directory not refreshed from any source", "lastRefresh", last.UTC().Format(time.RFC3339))
				}
			}
		}
	}()
	sshStreamsHook := newSSHStreams(fwd, sshReconcile)

	// Hardware is collected once here and at most hourly after (vendor tools, firmware tables);
	// samples never collect it.
	hardware := inventory.NewCache(nil)
	sampler := metrics.NewSampler()
	sampler.SetGPUCount(hardware.GPUCount)
	d := core.New(core.Deps{
		Mesh:            meshControl,
		Log:             log,
		Identity:        ident,
		Settings:        settings,
		Version:         build.Version,
		Dialer:          dialer,
		Policy:          store,
		Commands:        disp,
		Sampler:         sampler,
		Inventory:       hardware.Get,
		Streams:         sshStreamsHook,
		HostKeys:        hostKeysFor(sshd.Paths{Root: h.Root}, settings, ident),
		SshdStatus:      sshd.StatusSource{Paths: sshd.Paths{Root: h.Root}, Policy: store, Usernames: dirCache.Username}.Status,
		Directory:       dirCache,
		PortalKeys:      portalKeys,
		FetchPortalKeys: fetchPortalKeys,
		Accounts:        accountsOps,
	})

	owner := settings.Get()
	ln, err := listenLocal(layout, owner)
	if err != nil {
		log.Error("daemon initialization failed", "stage", "local socket")
		return err
	}
	api := &core.API{
		Daemon:    d,
		Policy:    store,
		Keys:      ident,
		Backend:   keys.Capability{Backend: "file", HardwareKey: false},
		Version:   build.Version,
		Now:       time.Now,
		RestartFn: restart,
		Settings:  settings,
		Connect:   fwd,
	}
	dial := localapi.MeshDialConfig{OwnerUID: owner.OwnerUID, OwnerSID: owner.OwnerSID}
	if meshControl != nil {
		dial.DialContext = meshControl.DialContext
		api.NamesProblem = meshControl.DNSProblem
	}
	go func() {
		if err := localapi.Serve(ctx, ln, api, dial); err != nil {
			log.Error("local API stopped", "error", err)
		}
	}()
	idle := newSessionTracker(time.Now())
	go idle.run(ctx, d.ActiveSessions)
	go autoUpdate(ctx, up, settings, log, idle, d.ActiveSessions, restart)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	if err := cleanupMeshDNS(ctx, h); err != nil {
		log.Warn("Could not clear an earlier Connect DNS rule", "error", err)
	}
	return d.Run(ctx)
}

// sessionTracker records when the last data stream ended, for the updater's idle rule. Before any
// stream has run, the daemon's start time stands in for it.
type sessionTracker struct {
	mu        sync.Mutex
	lastEnd   time.Time
	wasActive bool
}

func newSessionTracker(started time.Time) *sessionTracker {
	return &sessionTracker{lastEnd: started}
}

// run samples the open-stream count until ctx ends.
func (t *sessionTracker) run(ctx context.Context, active func() int) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		t.observe(active() > 0, time.Now())
	}
}

func (t *sessionTracker) observe(active bool, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if active {
		t.wasActive = true
		return
	}
	if t.wasActive {
		t.wasActive = false
		t.lastEnd = now
	}
}

// LastEnd is when the most recent stream ended (or the daemon started).
func (t *sessionTracker) LastEnd() time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lastEnd
}

// autoUpdate checks for releases every 10 minutes and installs them under the rule in
// updater.Due. It reads the open streams (ActiveSessions) and the tracked idle time.
func autoUpdate(ctx context.Context, up *updater.Updater, settings *core.SettingsStore, log *slog.Logger, idle *sessionTracker, active func() int, restart func()) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !settings.Get().AutoUpdate {
			continue
		}
		plan, err := up.Available(ctx)
		if err != nil || plan == nil {
			continue
		}
		now := time.Now()
		firstSeen, err := releaseFirstSeen(settings, plan.Latest, now)
		if err != nil {
			log.Warn("cannot record release observation", "error", err)
			continue
		}
		dec := updater.Due(true, now, firstSeen, idle.LastEnd(), active())
		if !dec.Install {
			continue
		}
		log.Info("installing automatic update", "to", plan.Latest, "reason", dec.Reason)
		if _, err := up.ApplyVersion(ctx, plan.Latest); err != nil {
			log.Error("automatic update failed", "to", plan.Latest, "error", err)
			continue
		}
		restart()
	}
}

// Avoid rewriting the settings file on every check while a release waits for idle.
func releaseFirstSeen(settings *core.SettingsStore, tag string, now time.Time) (time.Time, error) {
	if seen, err := time.Parse(time.RFC3339, settings.Get().FirstSeen[tag]); err == nil && !seen.IsZero() {
		return seen, nil
	}
	now = now.UTC().Truncate(time.Second)
	err := settings.Update(func(s *core.Settings) {
		if s.FirstSeen == nil {
			s.FirstSeen = map[string]string{}
		}
		s.FirstSeen[tag] = now.Format(time.RFC3339)
	})
	return now, err
}

// secureFile restricts the key file: root-only on Unix (created 0600), SYSTEM and Administrators
// on Windows.
func secureFile(h Host) func(path string) error {
	if h.GOOS != "windows" {
		return nil
	}
	return func(path string) error {
		cmd := exec.CommandContext(context.Background(), "icacls", path, "/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F") //nolint:gosec // fixed tool and arguments
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("restrict %s to SYSTEM and Administrators: %w: %s", path, err, out)
		}
		return nil
	}
}
