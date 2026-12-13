//go:build connect2

package mesh

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

type handshakePipe struct{ net.Conn }

func (p handshakePipe) CloseWrite() error { return p.Close() }

func handshakePair(t *testing.T) (Handshake, Handshake) {
	t.Helper()
	node := func(name, ip string) Handshake {
		t.Helper()
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		addr := netip.MustParseAddr(ip)
		pin, doc := signed(t, protocol.Key{
			Type: protocol.KeyType, Node: name, IP: addr,
			PublicKey: policy.EncodeBase64URL(key.PublicKey().Bytes()),
			IssuedAt:  policy.NewTimestamp(now), ExpiresAt: policy.NewTimestamp(now.Add(time.Hour)),
		})
		return Handshake{
			Local: Enrollment{Machine: name, Pin: pin, IP: addr}, Signed: doc,
			Peer: authz.Peer{Kind: "machine"}, Revoked: func(string) bool { return false }, GrantID: "grant",
		}
	}
	a, b := node("a", "10.77.1.1"), node("b", "10.77.1.2")
	a.Remote, b.Remote = b.Local, a.Local
	return a, b
}

func TestMeshHandshake(t *testing.T) {
	a, b := handshakePair(t)
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	type result struct {
		local protocol.Binding
		peer  PeerStream
		err   error
	}
	done := make(chan result, 1)
	go func() {
		l, p, err := a.Initiate(ctx, handshakePipe{left})
		done <- result{l, p, err}
	}()
	hdr, err := clientstream.ReadHeader(right)
	if err != nil || hdr.GetKind() != controlv1.StreamHeader_KIND_MESH || hdr.TargetMachineId != "b" || hdr.GrantId != "grant" || hdr.Requester != nil {
		t.Fatalf("unexpected request: %v", err)
	}
	hdr.TargetMachineId = ""
	hdr.Requester = &controlv1.Requester{DeviceKeyId: a.Local.Pin.ID, UserId: "ignored"}
	local, peer, err := b.Accept(ctx, handshakePipe{right}, hdr)
	if err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil || r.local != peer.Peer.Binding || local != r.peer.Peer.Binding || peer.Peer.User != "" || peer.Stream == nil || r.peer.Stream == nil {
		t.Fatalf("bindings or peer attributes not preserved: %v", r.err)
	}
	cancel()
	_ = right.SetReadDeadline(time.Now().Add(time.Second))
	go func() { _ = protocol.WriteDatagram(r.peer.Stream, []byte("packet")) }()
	got, err := protocol.ReadDatagram(peer.Stream, make([]byte, 16))
	if err != nil || string(got) != "packet" {
		t.Fatalf("stream not reusable: %v", err)
	}
}

func TestMeshHandshakeReject(t *testing.T) {
	a, b := handshakePair(t)
	for _, tc := range []string{"source", "target", "kind", "service", "grant", "revoked", "lease", "pin", "expired", "canceled", "timeout"} {
		t.Run(tc, func(t *testing.T) {
			h := b
			hdr := &controlv1.StreamHeader{Kind: controlv1.StreamHeader_KIND_MESH, GrantId: h.GrantID, Requester: &controlv1.Requester{DeviceKeyId: a.Local.Pin.ID}}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			doc := a.Signed
			switch tc {
			case "source":
				hdr.Requester.DeviceKeyId = "wrong"
			case "target":
				hdr.TargetMachineId = "wrong"
			case "kind":
				hdr.Kind = controlv1.StreamHeader_KIND_FORWARD
			case "service":
				hdr.Service = "ssh"
			case "grant":
				hdr.GrantId = "wrong"
			case "revoked":
				h.Revoked = func(id string) bool { return id == a.Local.Pin.ID }
			case "lease":
				h.Remote.IP = netip.MustParseAddr("10.77.1.9")
			case "pin":
				other, _ := handshakePair(t)
				h.Remote.Pin = other.Local.Pin
				hdr.Requester.DeviceKeyId = h.Remote.Pin.ID
			case "expired":
				key, err := ecdh.X25519().GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				now := time.Now()
				pin, env := signed(t, protocol.Key{
					Type: protocol.KeyType, Node: a.Local.Machine, IP: a.Local.IP,
					PublicKey: policy.EncodeBase64URL(key.PublicKey().Bytes()),
					IssuedAt:  policy.NewTimestamp(now.Add(-time.Hour)), ExpiresAt: policy.NewTimestamp(now),
				})
				h.Remote.Pin, doc, hdr.Requester.DeviceKeyId = pin, env, pin.ID
			case "timeout":
				short, stop := context.WithTimeout(ctx, 15*time.Millisecond)
				defer stop()
				ctx = short
			}
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			if tc == "canceled" {
				go func() { _, _ = left.Write([]byte{0}); cancel() }()
			} else if tc != "timeout" {
				data, err := doc.Canonical()
				if err != nil {
					t.Fatal(err)
				}
				go func() { _ = protocol.WriteDatagram(left, data) }()
			}
			_, peer, err := h.Accept(ctx, handshakePipe{right}, hdr)
			if tc != "canceled" && tc != "timeout" && !errors.Is(err, errHandshake) {
				t.Fatalf("wanted authentication failure, got %v", err)
			}
			if err == nil || peer.Stream != nil || (tc == "canceled" && !errors.Is(err, context.Canceled)) {
				t.Fatalf("expected rejection, got %v", err)
			}
			_ = left.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := left.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("failed stream not closed: %v", err)
			}
		})
	}
}
