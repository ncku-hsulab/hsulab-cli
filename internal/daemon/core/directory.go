package core

import (
	"context"
	"errors"
	"log/slog"
	"time"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
)

// directoryCheckInterval is how often the daemon looks at the directory snapshot's age. The
// snapshot expires after directory.CacheTTL (5 min) counted from its issuedAt, so a check every 30 s
// asks for a fresh proof in time and never more than once per check.
const directoryCheckInterval = 30 * time.Second

// FirstSnapshotWindow is how long after start the daemon waits for its first directory snapshot before it logs a
// warning. Without one, role grants and admin status stay closed (directory.Cache is empty).
const FirstSnapshotWindow = 10 * time.Minute

// snapshotClock is the part of the directory cache the start check reads.
type snapshotClock interface {
	LastRefresh() (time.Time, bool)
}

// WarnNoSnapshot waits window and logs a warning when the directory has accepted no snapshot by then. It returns at
// once when ctx ends first. wait is the timer (nil uses the real clock); tests pass a fake one.
func WarnNoSnapshot(ctx context.Context, dir snapshotClock, log *slog.Logger, window time.Duration, wait func(context.Context, time.Duration) bool) {
	if wait == nil {
		wait = sleepCtx
	}
	if !wait(ctx, window) {
		return
	}
	if _, ok := dir.LastRefresh(); ok {
		return
	}
	log.Warn("no directory snapshot received since start", "window", window.String())
}

// portalKeysInterval is how often the Portal stream keys are refetched from the Portal origin, even when
// no proof asks for them (PROTOCOL.md 12.1c, H2).
const portalKeysInterval = time.Hour

// portalKeysRetry is the shortest time between two fetches of the Portal stream keys, so a Portal that
// is down, or a proof signed by an unknown key, cannot make the daemon fetch on every proof.
const portalKeysRetry = time.Minute

// portalKeysTimeout bounds one fetch of the Portal stream keys.
const portalKeysTimeout = 30 * time.Second

// directoryWatch asks the relay for Portal's directory proof at session start and whenever the held
// snapshot is stale (PROTOCOL 12.1, "Role grants and the admin pseudo-grant"). The Portal keys come from
// the Portal origin before the first proof, and again when a proof is signed by a key not yet trusted.
func (d *Daemon) directoryWatch(ctx context.Context, send func(*controlv1.Envelope)) {
	if d.deps.Directory == nil || d.deps.PortalKeys == nil {
		return
	}
	request := func() {
		send(&controlv1.Envelope{Body: &controlv1.Envelope_DirectoryProofRequest{DirectoryProofRequest: &controlv1.DirectoryProofRequest{}}})
	}
	d.refreshPortalKeys(ctx)
	request()
	ticker := time.NewTicker(directoryCheckInterval)
	defer ticker.Stop()
	keysTicker := time.NewTicker(portalKeysInterval)
	defer keysTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !d.deps.Directory.Fresh() {
				request()
			}
		case <-keysTicker.C:
			d.refreshPortalKeys(ctx)
		case <-d.keysWanted:
			d.refreshPortalKeys(ctx)
		}
	}
}

// refreshPortalKeys fetches Portal's P2 key set from the Portal origin this machine was installed with and
// accepts it. The relay is never a source of keys (PROTOCOL.md 12.1c, H2). A proof that waited for a key
// is checked again once the keys arrive.
func (d *Daemon) refreshPortalKeys(ctx context.Context) {
	if d.deps.FetchPortalKeys == nil || d.deps.PortalKeys == nil {
		return
	}
	d.mu.Lock()
	d.keysFetchedAt = time.Now()
	d.mu.Unlock()
	fctx, cancel := context.WithTimeout(ctx, portalKeysTimeout)
	defer cancel()
	keys, err := d.deps.FetchPortalKeys(fctx)
	if err != nil {
		d.deps.Log.Warn("portal keys not fetched", "error", err.Error())
		return
	}
	if err := d.deps.PortalKeys.AcceptOrigin(keys); err != nil {
		d.deps.Log.Warn("portal keys refused", "error", err.Error())
		return
	}
	if p := d.takePendingProof(); p != nil {
		d.acceptDirectoryProof(*p)
	}
}

// wantPortalKeys asks directoryWatch to fetch the Portal keys again, at most once per portalKeysRetry.
func (d *Daemon) wantPortalKeys() {
	if d.deps.FetchPortalKeys == nil || d.keysWanted == nil {
		return
	}
	retry := portalKeysRetry
	if d.deps.KeysRetry > 0 {
		retry = d.deps.KeysRetry
	}
	d.mu.Lock()
	recent := !d.keysFetchedAt.IsZero() && time.Since(d.keysFetchedAt) < retry
	d.mu.Unlock()
	if recent {
		return
	}
	select {
	case d.keysWanted <- struct{}{}:
	default:
	}
}

// setPendingProof keeps a proof until the Portal key that signed it is known.
func (d *Daemon) setPendingProof(p directory.Proof) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pendingProof = &p
}

// takePendingProof returns and clears the waiting proof, if any.
func (d *Daemon) takePendingProof() *directory.Proof {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.pendingProof
	d.pendingProof = nil
	return p
}

// acceptDirectoryProof verifies a signed snapshot under the trusted Portal keys. A proof signed by a key this
// daemon does not trust yet waits for the Portal origin to supply that key.
func (d *Daemon) acceptDirectoryProof(p directory.Proof) {
	if d.deps.Directory == nil || d.deps.PortalKeys == nil {
		return
	}
	snap, err := d.deps.PortalKeys.Verify(p)
	if errors.Is(err, directory.ErrUntrustedKey) {
		// Until the Portal keys have been fetched, a proof simply waits for them: that is not an untrusted key, so
		// nothing is reported (the relay would log a re-pin warning about a new machine's first proof). Once keys are
		// present and the proof still fails, the kid is reported as untrusted.
		if len(d.deps.PortalKeys.Trusted()) > 0 {
			d.reportDirectoryStatus(false, p.KID)
		}
		d.setPendingProof(p)
		d.wantPortalKeys()
		return
	}
	if err != nil {
		d.deps.Log.Warn("directory proof refused", "error", err.Error())
		return
	}
	d.reportDirectoryStatus(true, p.KID)
	if err := d.deps.Directory.Put(snap); err != nil {
		d.deps.Log.Warn("directory snapshot refused", "error", err.Error())
		return
	}
	// The snapshot's revocations are an input of their own: they take effect now, not at the next relay batch.
	if err := d.resolveRevocations(nil); err != nil {
		d.deps.Log.Warn("snapshot revocations not applied", "error", err.Error())
	}
	// Usernames feed the same-name SSH default, so the principals index is rebuilt (PROTOCOL.md 12.5).
	d.recheckStreams()
}

// directoryStatus is the trust state of the directory signing kid last reported to the relay.
type directoryStatus struct {
	known   bool
	trusted bool
	kid     string
}

// reportDirectoryStatus sends DirectoryStatus{trusted, kid} to the relay when the state changes. An untrusted kid
// makes the relay and Connect report that the machine needs a Portal key re-pin (portal_key_untrusted).
func (d *Daemon) reportDirectoryStatus(trusted bool, kid string) {
	d.mu.Lock()
	changed := !d.dirStatus.known || d.dirStatus.trusted != trusted || d.dirStatus.kid != kid
	if changed {
		d.dirStatus = directoryStatus{known: true, trusted: trusted, kid: kid}
	}
	send := d.sessionSend
	d.mu.Unlock()
	if !changed || send == nil {
		return
	}
	send(&controlv1.Envelope{Body: &controlv1.Envelope_DirectoryStatus{DirectoryStatus: &controlv1.DirectoryStatus{Trusted: trusted, Kid: kid}}})
}

// acceptPortalPin applies a PortalKeyPin (an emergency re-pin signed by a machine signer). The
// caller has verified the document; the directory checks that it is newer than the last pin.
func (d *Daemon) acceptPortalPin(kids []string, issuedAt time.Time) error {
	if d.deps.PortalKeys == nil {
		return errors.New("portal keys not configured")
	}
	if err := d.deps.PortalKeys.Pin(kids, issuedAt); err != nil {
		return err
	}
	// Snapshots verified under the old keys are no longer evidence; the next proof is fetched fresh.
	d.takePendingProof()
	return nil
}
