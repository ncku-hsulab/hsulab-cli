package forward

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// The first key a machine presents is pinned. A later key for the same machine ID is refused: nothing mounts, the
// status carries the zh-Hant alert naming the command, and the key is used only after `connect trust`.
func TestChangedMachineKeyIsRefusedUntilTrusted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, ownerGrant)
	clientMgr, _, _ := forwardWorld(t, ctx, w, nil)
	clientMgr.cfg.Policy = anchoredClientStore(t, w.owner)

	if err := clientMgr.ApplyAccessView(ctx, mountView(1, "gpu1", w, w.target.Public, w.genesis)); err != nil {
		t.Fatal(err)
	}
	if st := clientMgr.Status(); len(st.Mounts) != 1 || len(st.Alerts) != 0 {
		t.Fatalf("first key not mounted: %+v", st)
	}

	// The same machine ID now presents another key, signed in a genesis by the same owner.
	replaced := newKeypair(t)
	replacedGenesis := w.owner.genesis(t, replaced, ownerGrant(w.owner))
	if err := clientMgr.ApplyAccessView(ctx, mountView(2, "gpu1", w, replaced.Public, replacedGenesis)); err != nil {
		t.Fatal(err)
	}
	st := clientMgr.Status()
	if len(st.Mounts) != 0 {
		t.Fatalf("a changed key was mounted without confirmation: %+v", st.Mounts)
	}
	if len(st.Alerts) != 1 || !strings.Contains(st.Alerts[0], "hsulab connect trust gpu1") {
		t.Fatalf("alert = %q, want the zh-Hant message naming the trust command", st.Alerts)
	}
	if !strings.Contains(st.Alerts[0], "停止連線") {
		t.Fatalf("alert is not the zh-Hant explanation: %q", st.Alerts[0])
	}

	// Confirming pins the new key and brings the mount back from the last view.
	if err := clientMgr.ConnectTrust(ctx, localapi.ConnectTrust{MachineID: fxMachineID}); err != nil {
		t.Fatalf("trust: %v", err)
	}
	st = clientMgr.Status()
	if len(st.Mounts) != 1 || len(st.Alerts) != 0 {
		t.Fatalf("after trust = %+v", st)
	}
	if !st.Mounts[0].Listening {
		t.Fatalf("the trusted machine's mount is not listening: %+v", st.Mounts[0])
	}
	if pinned, ok := clientMgr.state.PinnedTargetKey(fxMachineID); !ok || string(pinned) != string(replaced.Public) {
		t.Fatal("confirming did not pin the new key")
	}
}

// Nothing to confirm is an error, so a stray `connect trust` changes no pin.
func TestTrustWithoutChangeIsRefused(t *testing.T) {
	ctx := context.Background()
	m, _ := newClient(t, Self{}, newFakeNet(), newFakeNetwork(), time.Now)
	if err := m.ConnectTrust(ctx, localapi.ConnectTrust{MachineID: fxMachineID}); err == nil {
		t.Fatal("trust accepted for a machine with no changed key")
	}
}
