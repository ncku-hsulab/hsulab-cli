//go:build connect2

package mesh

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Enrollment is an independent directory snapshot, never learned from a stream.
type Enrollment struct {
	Machine string
	Pin     policy.PinnedKey
	IP      netip.Addr
}

func (e Enrollment) valid() bool {
	pin, err := policy.NewEd25519Key(e.Pin.Public)
	return err == nil && pin.ID == e.Pin.ID && pin.Type == e.Pin.Type && e.Pin.Session == nil &&
		e.Machine != "" && protocol.NodeIP(e.IP)
}

// Handshake authenticates bindings only. Peer attributes come from the trusted
// directory, never the relay requester. The caller owns ongoing revocation.
type Handshake struct {
	Local, Remote Enrollment
	Signed        policy.Envelope
	Peer          authz.Peer
	GrantID       string
	Revoked       func(keyID string) bool
}

var errHandshake = errors.New("mesh stream authentication failed")

// Initiate writes a request on a fresh authenticated machine stream.
func (h Handshake) Initiate(ctx context.Context, st transport.Stream) (protocol.Binding, PeerStream, error) {
	return h.exchange(ctx, st, nil, true)
}

// Accept takes a header already read from the relay. The relay strips the
// target and replaces requester with the authenticated source machine.
func (h Handshake) Accept(ctx context.Context, st transport.Stream, hdr *controlv1.StreamHeader) (protocol.Binding, PeerStream, error) {
	return h.exchange(ctx, st, hdr, false)
}

func (h Handshake) active() bool {
	return !h.Peer.Revoked && h.Revoked != nil && !h.Revoked(h.Local.Pin.ID) && !h.Revoked(h.Remote.Pin.ID)
}

func (h Handshake) exchange(ctx context.Context, st transport.Stream, hdr *controlv1.StreamHeader, initiate bool) (protocol.Binding, PeerStream, error) {
	if st == nil {
		return protocol.Binding{}, PeerStream{}, errHandshake
	}
	ctx, cancel := context.WithTimeout(ctx, clientstream.OpenTimeout)
	defer cancel()
	success := false
	defer func() {
		if !success {
			_ = st.SetDeadline(time.Now())
			_ = st.Close()
		}
	}()
	if err := ctx.Err(); err != nil {
		return protocol.Binding{}, PeerStream{}, err
	}
	deadline, _ := ctx.Deadline()
	if err := st.SetDeadline(deadline); err != nil {
		return protocol.Binding{}, PeerStream{}, err
	}
	stop := context.AfterFunc(ctx, func() {
		if err := st.SetDeadline(time.Now()); err != nil {
			_ = st.Close()
		}
	})
	local, remote, err := h.verify(st, hdr, initiate)
	stopped := stop()
	if ctx.Err() != nil {
		return protocol.Binding{}, PeerStream{}, ctx.Err()
	}
	if err != nil {
		return protocol.Binding{}, PeerStream{}, err
	}
	now := time.Now()
	if !stopped || !now.Before(deadline) || !local.Valid(now) || !remote.Valid(now) || !h.active() {
		return protocol.Binding{}, PeerStream{}, errHandshake
	}
	if err := st.SetDeadline(time.Time{}); err != nil {
		return protocol.Binding{}, PeerStream{}, err
	}
	h.Peer.Binding = remote
	success = true
	return local, PeerStream{Peer: h.Peer, Stream: st}, nil
}

func (h Handshake) verify(st transport.Stream, hdr *controlv1.StreamHeader, initiate bool) (protocol.Binding, protocol.Binding, error) {
	var empty protocol.Binding
	edgeIP := protocol.EdgeIP(h.Peer.Kind)
	validRemote := h.Remote.valid() && (h.Peer.Kind == "machine" || h.Peer.Kind == "shared")
	if edgeIP.IsValid() {
		validRemote = !initiate && h.GrantID != "" && h.Remote.Machine == h.Peer.Kind && h.Remote.IP == edgeIP
	}
	if !h.Local.valid() || !validRemote || h.Local.Machine == h.Remote.Machine ||
		h.Local.IP == h.Remote.IP || h.Local.IP.BitLen() != h.Remote.IP.BitLen() ||
		h.Local.Pin.ID == h.Remote.Pin.ID || !h.active() {
		return empty, empty, errHandshake
	}
	if !initiate && (hdr.GetKind() != controlv1.StreamHeader_KIND_MESH || hdr.GetTargetMachineId() != "" ||
		hdr.GetRequester().GetDeviceKeyId() != h.Remote.Pin.ID || hdr.GetGrantId() != h.GrantID ||
		hdr.GetRouteId() != "" || hdr.GetService() != "" || hdr.GetPort() != 0 || hdr.GetSshAccount() != "") {
		return empty, empty, errHandshake
	}
	local, err := protocol.VerifyKey(h.Signed, h.Local.Pin, h.Local.Machine, h.Local.IP, time.Now())
	if err != nil {
		return empty, empty, errHandshake
	}
	data, err := h.Signed.Canonical()
	if err != nil {
		return empty, empty, errHandshake
	}
	if initiate {
		request := &controlv1.StreamHeader{Kind: controlv1.StreamHeader_KIND_MESH, TargetMachineId: h.Remote.Machine, GrantId: h.GrantID}
		if err := clientstream.WriteHeader(st, request); err != nil {
			return empty, empty, err
		}
		if err := protocol.WriteDatagram(st, data); err != nil {
			return empty, empty, err
		}
	}
	raw, err := protocol.ReadDatagram(st, make([]byte, 65535))
	if err != nil {
		return empty, empty, err
	}
	env, err := policy.DecodeEnvelope(raw)
	if err != nil {
		return empty, empty, errHandshake
	}
	canonical, err := env.Canonical()
	if err != nil || !bytes.Equal(raw, canonical) {
		return empty, empty, errHandshake
	}
	now := time.Now()
	var remote protocol.Binding
	if edgeIP.IsValid() {
		remote, err = protocol.VerifyEdgeKey(env, h.Remote.Pin, h.Peer.Kind, now)
	} else {
		remote, err = protocol.VerifyKey(env, h.Remote.Pin, h.Remote.Machine, h.Remote.IP, now)
	}
	if err != nil || local.PublicKey() == remote.PublicKey() || !local.Valid(now) || !h.active() {
		return empty, empty, errHandshake
	}
	if !initiate {
		if err := protocol.WriteDatagram(st, data); err != nil {
			return empty, empty, err
		}
	}
	return local, remote, nil
}
