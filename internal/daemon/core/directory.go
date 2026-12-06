package core

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
)

// directoryCheckInterval is how often the daemon looks at the directory snapshot's age. The
// snapshot expires after directory.CacheTTL (5 min), so a check every 30 s asks for a fresh proof in
// time and never more than once per check.
const directoryCheckInterval = 30 * time.Second

// directoryWatch asks the relay for Portal's directory proof at session start and whenever the held
// snapshot is stale (PROTOCOL 12.1, "Role grants and the admin pseudo-grant").
func (d *Daemon) directoryWatch(ctx context.Context, send func(*controlv1.Envelope)) {
	if d.deps.Directory == nil || d.deps.PortalKeys == nil {
		return
	}
	request := func() {
		send(&controlv1.Envelope{Body: &controlv1.Envelope_DirectoryProofRequest{DirectoryProofRequest: &controlv1.DirectoryProofRequest{}}})
	}
	request()
	ticker := time.NewTicker(directoryCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !d.deps.Directory.Fresh() {
				request()
			}
		}
	}
}

// acceptPortalKeys takes Portal's P2 JWK set (`{"keys": [...]}`). The first set is trusted on first
// use. Later sets only add key material: trust comes from an endorsement chain in a signed snapshot
// or from a machine-signer pin (PortalKeyPin), never from the relay's copy of the set.
func (d *Daemon) acceptPortalKeys(jwks []byte) {
	if d.deps.PortalKeys == nil {
		return
	}
	var set struct {
		Keys []directory.JWK `json:"keys"`
	}
	if err := json.Unmarshal(jwks, &set); err != nil {
		d.deps.Log.Warn("portal keys refused", "error", "unreadable")
		return
	}
	if err := d.deps.PortalKeys.AcceptSet(set.Keys); err != nil {
		d.deps.Log.Warn("portal keys refused", "error", err.Error())
		return
	}
	// A proof that arrived before its key set is checked now.
	if d.pendingProof != nil {
		p := *d.pendingProof
		d.pendingProof = nil
		d.acceptDirectoryProof(p)
	}
}

// acceptDirectoryProof verifies a signed snapshot under the trusted Portal keys. A proof signed by a
// key this daemon does not trust yet waits for the matching key set.
func (d *Daemon) acceptDirectoryProof(p directory.Proof) {
	if d.deps.Directory == nil || d.deps.PortalKeys == nil {
		return
	}
	snap, err := d.deps.PortalKeys.Verify(p)
	if errors.Is(err, directory.ErrUntrustedKey) {
		// Until a Portal key set has arrived, a proof simply waits for it: that is not an untrusted key, so nothing is
		// reported (the relay would log a re-pin warning about a new machine's first proof). Once keys are present and
		// the proof still fails, the kid is reported as untrusted.
		if len(d.deps.PortalKeys.Trusted()) > 0 {
			d.reportDirectoryStatus(false, p.KID)
		}
		d.pendingProof = &p
		return
	}
	if err != nil {
		d.deps.Log.Warn("directory proof refused", "error", err.Error())
		return
	}
	d.reportDirectoryStatus(true, p.KID)
	d.deps.Directory.Put(snap)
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
	d.pendingProof = nil
	return nil
}
