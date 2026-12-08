package forward

import (
	"context"
	"testing"
)

// An access view that arrives before the directory snapshot is refused for its genesis (fail closed), and mounts
// once a fresh snapshot anchors it: the recheck that follows the snapshot re-applies the held view (PROTOCOL.md 12.8).
func TestAccessViewMountsWhenDirectoryArrivesLater(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, ownerGrant)
	clientMgr, _, _ := forwardWorld(t, ctx, w, nil)
	st := clientStore(t)
	st.SetDirectory(nil) // no snapshot yet (clientStore installs an all-ACTIVE one)
	clientMgr.cfg.Policy = st

	if err := clientMgr.ApplyAccessView(ctx, mountView(1, "gpu1", w, w.target.Public, w.genesis)); err != nil {
		t.Fatal(err)
	}
	if n := len(clientMgr.Status().Mounts); n != 0 {
		t.Fatalf("mounted without a directory snapshot: %d mounts", n)
	}

	st.SetDirectory(passkeyDir{passkey: w.owner.pin.ID})
	clientMgr.Recheck()
	if n := len(clientMgr.Status().Mounts); n != 1 {
		t.Fatalf("held access view not mounted after the snapshot arrived: %d mounts", n)
	}
}
