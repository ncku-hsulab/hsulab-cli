//go:build connect2

package mesh

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

// A failed system resolver is reported and tried once per generation. The mesh keeps running.
func TestMeshControllerDNSFailure(t *testing.T) {
	machine, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pin, err := machine.PinnedKey()
	if err != nil {
		t.Fatal(err)
	}
	human, env := signed(t, docs.Policy{
		Type: docs.PolicyType, Machine: "gpu1", Version: 1, Grants: []docs.Grant{},
		Enrollment: &docs.Enrollment{Name: "gpu1", Kind: "PERSONAL", Owner: "owner", KeyID: pin.ID},
	})
	wire, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	trust := docs.Trust{Machine: func(string, []byte, policy.PinnedKey) (identity.Authority, error) {
		return identity.Authority{Keys: []policy.PinnedKey{human}}, nil
	}}
	calls := make(chan string, 4)
	result := errors.New("systemd-resolved is not running")
	c := &Controller{
		Keys: &keys.MeshKeys{Identity: machine}, Directory: &controllerDirectory{local: "gpu1", trust: trust},
		Local: func() string { return "gpu1" },
		Device: func(context.Context, protocol.Binding, []protocol.Binding) (tun.Device, error) {
			return tuntest.NewChannelTUN().TUN(), nil
		},
		DNS: func(ctx context.Context, iface string, _ func(string) netip.Addr) error {
			calls <- iface
			if result != nil {
				return result
			}
			<-ctx.Done()
			return nil
		},
	}
	view := &controlv1.MeshView{Machines: []*controlv1.MeshMachine{{MachineId: "gpu1", Address: "10.77.4.1", PublicKey: pin.Public, Policies: [][]byte{wire}}}}
	start := func() func() {
		stop := c.StartSession(t.Context(), &controllerCarrier{})
		if err := c.ApplyMeshView(view); err != nil {
			t.Fatal(err)
		}
		<-calls
		return stop
	}
	stop := start()
	for deadline := time.Now().Add(5 * time.Second); c.DNSProblem() == ""; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("failure not reported")
		}
	}
	if err := c.ApplyMeshView(view); err != nil || c.DNSProblem() != result.Error() || len(calls) != 0 {
		t.Fatalf("err=%v problem=%q retries=%d", err, c.DNSProblem(), len(calls))
	}
	c.mu.Lock()
	alive := c.active != nil && c.active.ctx.Err() == nil
	c.mu.Unlock()
	if !alive {
		t.Fatal("DNS failure stopped the mesh")
	}
	stop()
	// The next session tries again and clears the report.
	result = nil
	defer start()()
	if c.DNSProblem() != "" {
		t.Fatal("stale problem", c.DNSProblem())
	}
}
