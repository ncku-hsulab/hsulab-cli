//go:build connect2

package mesh

import (
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestMeshDNS(t *testing.T) {
	local := makeEndpoint(t, "local", "10.77.1.1")
	dst := makeEndpoint(t, "remote", "10.77.1.2")
	v6 := makeEndpoint(t, "other", "fd68:7375:6c61::103")
	allowed := DNSMachine{Peer: dst.peer, Target: *dst.policy.Load()}
	view := DNSView{Local: local.peer, Machines: map[string]DNSMachine{
		"gpu":   allowed,
		"lab":   {Peer: v6.peer, Target: *v6.policy.Load()},
		"wrong": {Peer: dst.peer, Target: *v6.policy.Load()},
	}}
	now := time.Now()
	check := func(name string, typ dnsmessage.Type, code dnsmessage.RCode, want netip.Addr) {
		t.Helper()
		q := dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}
		msg := dnsmessage.Message{Header: dnsmessage.Header{ID: 42}, Questions: []dnsmessage.Question{q}}
		wire, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := view.Answer(wire, now)
		if err != nil {
			t.Fatal(err)
		}
		var got dnsmessage.Message
		if err := got.Unpack(raw); err != nil {
			t.Fatal(err)
		}
		if !got.Response || got.ID != 42 || got.RCode != code || len(got.Questions) != 1 || got.Questions[0] != q {
			t.Fatalf("%s: unexpected response %+v", name, got)
		}
		if !want.IsValid() {
			if len(got.Answers) != 0 {
				t.Fatalf("%s leaked an answer", name)
			}
			// A negative answer inside the zone carries its own one-second lifetime.
			soa := 0
			if code != dnsmessage.RCodeRefused {
				soa = 1
			}
			if len(got.Authorities) != soa || soa == 1 && got.Authorities[0].Header.TTL != 1 {
				t.Fatalf("%s: unexpected authority %+v", name, got.Authorities)
			}
			return
		}
		if len(got.Authorities) != 0 {
			t.Fatalf("%s: positive answer with authority", name)
		}
		if len(got.Answers) != 1 || got.Answers[0].Header.TTL != 0 {
			t.Fatalf("%s: unexpected answers %+v", name, got.Answers)
		}
		var addr netip.Addr
		switch body := got.Answers[0].Body.(type) {
		case *dnsmessage.AResource:
			addr = netip.AddrFrom4(body.A)
		case *dnsmessage.AAAAResource:
			addr = netip.AddrFrom16(body.AAAA)
		}
		if addr != want {
			t.Fatalf("%s: got %v, want %v", name, addr, want)
		}
	}
	const gpu = "GPU.HsuLab.Internal."
	check(gpu, dnsmessage.TypeA, dnsmessage.RCodeSuccess, dst.peer.Binding.Address())
	check("lab.hsulab.internal.", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, v6.peer.Binding.Address())
	check(gpu, dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, netip.Addr{})
	check("gpu.example.", dnsmessage.TypeA, dnsmessage.RCodeRefused, netip.Addr{})
	hidden := func(name string) {
		t.Helper()
		check(name, dnsmessage.TypeA, dnsmessage.RCodeNameError, netip.Addr{})
	}
	for _, name := range []string{"wrong", "missing", "ssh.gpu", "gpu.ssh", "jupyter.gpu"} {
		hidden(name + ".hsulab.internal.")
	}
	view.Local.Owner = "different"
	hidden(gpu)
	view.Local = local.peer
	revoked := allowed
	revoked.Target.Revoked = map[string]bool{"owner": true}
	view.Machines["gpu"] = revoked
	hidden(gpu)
	revoked = allowed
	revoked.Peer.Revoked = true
	view.Machines["gpu"] = revoked
	hidden(gpu)
	view.Machines["gpu"] = allowed
	now = now.Add(2 * time.Hour)
	hidden(gpu)
}
