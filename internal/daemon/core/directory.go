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
// snapshot expires after directory.CacheTTL (5 min) counted from its issuedAt. A check every 30 s asks
// for the next proof directory.RefreshBefore ahead of that, never more than once per check, so the
// held snapshot is replaced while it is still fresh.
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

// portalKeysInterval is how often the Portal keys are refetched from the Portal origin, even when
// no proof asks for them (PROTOCOL.md 12.1c, H2).
const portalKeysInterval = time.Hour

// portalKeysRetry is the shortest time between two fetches of the Portal keys, so a Portal that
// is down, or a proof or chain that names an unknown key, cannot make the daemon fetch every time.
const portalKeysRetry = time.Minute

// portalKeysTimeout bounds one fetch of the Portal keys.
const portalKeysTimeout = 30 * time.Second

// directoryWatch asks the relay for Portal's directory proof at session start and whenever the held
// snapshot is about to go stale (PROTOCOL 12.1, "Role grants and the admin pseudo-grant"). The Portal keys come from
// the Portal origin before the first proof, and again when a proof is signed by a key not yet trusted or a chain names an
// unknown member key.
func (d *Daemon) directoryWatch(ctx context.Context, send func(*controlv1.Envelope)) {
	if d.deps.Directory == nil || d.deps.PortalKeys == nil {
		return
	}
	request := func() {
		send(&controlv1.Envelope{Body: &controlv1.Envelope_DirectoryProofRequest{DirectoryProofRequest: &controlv1.DirectoryProofRequest{}}})
	}
	d.refreshPortalKeys(ctx, send)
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
			if d.deps.Directory.RefreshDue() {
				request()
			}
		case <-keysTicker.C:
			d.refreshPortalKeys(ctx, send)
		case <-d.deps.PortalKeys.MemberKeyMissing():
			d.wantPortalKeys()
		case <-d.keysWanted:
			d.refreshPortalKeys(ctx, send)
		}
	}
}

// refreshPortalKeys fetches Portal's keys and checks again what the daemon could not verify without them.
func (d *Daemon) refreshPortalKeys(ctx context.Context, send func(*controlv1.Envelope)) {
	if !d.loadPortalKeys(ctx) {
		return
	}
	if p := d.takePendingProof(); p != nil {
		d.acceptDirectoryProof(*p)
	}
	// The held snapshot may list a revocation whose chain did not verify before.
	if err := d.resolveRevocations(nil); err != nil {
		d.deps.Log.Warn("snapshot revocations not applied", "error", err.Error())
	}
	if p := d.takePendingPolicy(); p != nil {
		d.acceptPolicy(p, send)
	}
	d.recheckStreams() // The Mesh view is verified again too.
}

// loadPortalKeys fetches Portal's P2 key set from the Portal origin this machine was installed with and trusts it. The
// relay is never a source of keys (PROTOCOL.md 12.1c, H2). It reports whether the set was accepted.
func (d *Daemon) loadPortalKeys(ctx context.Context) bool {
	if d.deps.FetchPortalKeys == nil || d.deps.PortalKeys == nil {
		return false
	}
	d.mu.Lock()
	d.keysFetchedAt = time.Now()
	d.mu.Unlock()
	fctx, cancel := context.WithTimeout(ctx, portalKeysTimeout)
	defer cancel()
	keys, err := d.deps.FetchPortalKeys(fctx)
	if err != nil {
		d.deps.Log.Warn("portal keys not fetched", "error", err.Error())
		return false
	}
	if err := d.deps.PortalKeys.AcceptOrigin(keys); err != nil {
		d.deps.Log.Warn("portal keys refused", "error", err.Error())
		return false
	}
	return true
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

// setPendingPolicy keeps a policy until the next Portal key set, or forgets the kept one (nil).
func (d *Daemon) setPendingPolicy(p *controlv1.Policy) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pendingPolicy = p
}

// takePendingPolicy returns and clears the waiting policy, if any.
func (d *Daemon) takePendingPolicy() *controlv1.Policy {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.pendingPolicy
	d.pendingPolicy = nil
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
		// The proof waits until the Portal origin serves its key.
		d.setPendingProof(p)
		d.wantPortalKeys()
		return
	}
	if err != nil {
		d.deps.Log.Warn("directory proof refused", "error", err.Error())
		return
	}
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
