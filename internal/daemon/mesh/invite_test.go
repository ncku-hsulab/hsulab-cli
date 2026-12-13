//go:build connect2

package mesh

import (
	"context"
	"crypto/ecdh"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

func TestMeshInvite(t *testing.T) {
	a, b := handshakePair(t)
	setup := func(h Handshake) *Runtime {
		t.Helper()
		id, err := keys.Generate()
		if err != nil {
			t.Fatal(err)
		}
		k := &keys.MeshKeys{Identity: id}
		h.Local.Pin, err = id.PinnedKey()
		if err != nil {
			t.Fatal(err)
		}
		_, h.Signed, err = k.Binding(h.Local.Machine, h.Local.Pin.ID, h.Local.IP, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return &Runtime{CrossOwner: true, Handshake: h, Keys: k, Allowed: func() bool { return true }, shared: &Activity{}}
	}
	src, dst := setup(a), setup(b)
	src.Handshake.Remote, dst.Handshake.Remote = dst.Handshake.Local, src.Handshake.Local
	opened := errors.New("reached discovery")
	for _, mode := range []string{"valid", "wrong grant", "revoked", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			sent := make(chan struct{})
			src.Open = func(ctx context.Context, _ protocol.Binding, _ PeerStream, _ *ecdh.PrivateKey, _ *Activity) (Pair, error) {
				select {
				case <-sent:
				case <-ctx.Done():
				}
				return nil, opened
			}
			done := make(chan error, 1)
			go func() { done <- src.Dial(ctx, &localCarrier{stream: handshakePipe{left}}, nil) }()
			header, err := clientstream.ReadHeader(right)
			if err != nil {
				t.Fatal(err)
			}
			header.TargetMachineId = ""
			header.Requester = &controlv1.Requester{DeviceKeyId: src.Handshake.Local.Pin.ID}
			local, remote, err := dst.Handshake.Accept(ctx, handshakePipe{right}, header)
			if err != nil {
				t.Fatal(err)
			}
			target := &Runtime{Handshake: dst.Handshake, Keys: dst.Keys, Allowed: dst.Allowed}
			switch mode {
			case "wrong grant":
				target.Handshake.GrantID = "other"
			case "revoked":
				target.Allowed = func() bool { return false }
			case "cancel":
				cancel()
			}
			if mode != "cancel" {
				err = target.exchangeInvite(ctx, local, remote, false)
				if mode == "revoked" {
					if err == nil {
						t.Fatal("sent an invite after revocation")
					}
					_ = right.Close()
				} else if err != nil && (mode != "wrong grant" || !errors.Is(err, io.ErrClosedPipe)) {
					t.Fatal(err)
				}
			}
			close(sent)
			select {
			case err := <-done:
				if err == nil || errors.Is(err, opened) != (mode == "valid") {
					t.Fatalf("unexpected discovery result: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("invite handshake did not stop")
			}
		})
	}
}
