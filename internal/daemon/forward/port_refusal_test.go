package forward

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// A device key may open any port of its owner's machine only when the machine's policy sets ownerAnyPort. With it off
// (the policy of the Mac that reported "connection refused"), the target refuses the stream: the handshake is refused
// (noise.ErrRefused), nothing is dialed, and the policy's reason is the stable service_not_published.
func TestServePortRefusedWithoutOwnerAnyPort(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, ownerGrant)
	var dialed []string
	clientMgr, _, _ := forwardWorld(t, ctx, w, &dialed)
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := make(chan error, 1)
	go func() {
		_ = ServePort(ctx, clientMgr.session(), w.deviceSelf(), fxMachineID, 9000, w.target.Public, ln, func(err error) { refused <- err })
	}()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	select {
	case err := <-refused:
		if !errors.Is(err, noise.ErrRefused) {
			t.Fatalf("refusal = %v, want noise.ErrRefused", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the target did not refuse the any-port stream")
	}
	if len(dialed) != 0 {
		t.Fatalf("target dialed %v", dialed)
	}
	self := w.deviceSelf()
	req, err := w.targetStore.VerifyRequester(self.Proof, self.Noise.Public)
	if err != nil {
		t.Fatal(err)
	}
	if d := w.targetStore.Authorize(time.Now(), req, policystore.KindForward, policystore.Target{Port: 9000}); d.Allowed || d.Reason != "service_not_published" {
		t.Fatalf("owner any-port decision = %+v, want refused with service_not_published", d)
	}
}
