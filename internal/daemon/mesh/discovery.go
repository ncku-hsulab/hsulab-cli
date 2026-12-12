//go:build connect2

package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

const (
	candidateType     = "hsulab.mesh-candidates/1"
	maxCandidates     = 8
	maxCandidateFrame = 4096
)

type candidateDoc struct {
	Type      string           `json:"type"`
	From      string           `json:"from"`
	To        string           `json:"to"`
	FromKey   string           `json:"fromKey"`
	ToKey     string           `json:"toKey"`
	ExpiresAt policy.Timestamp `json:"expiresAt"`
	LAN       []netip.AddrPort `json:"lan"`
}

func bindingKey(b protocol.Binding) string {
	k := b.PublicKey()
	return policy.EncodeBase64URL(k[:])
}

// DiscoverDirect is a symmetric, optional step after authentication and before
// any WireGuard traffic. Both participants must agree to exchange candidates.
// No common LAN is a successful relay-only result. On framing or authentication
// error the caller must retire the stream. On success the caller owns Direct.
func DiscoverDirect(ctx context.Context, local protocol.Binding, remote PeerStream, pin policy.PinnedKey, signer *keys.Identity) (*Direct, error) {
	if remote.Stream == nil || remote.Peer.Revoked || remote.Direct != nil || signer == nil || len(signer.Ed25519Private) != ed25519.PrivateKeySize {
		return nil, errHandshake
	}
	peer := remote.Peer.Binding
	if !local.Valid(time.Now()) || !peer.Valid(time.Now()) || local.Node() == peer.Node() || ctx.Err() != nil {
		return nil, errHandshake
	}
	interfaces := lanInterfaces()
	var socket *net.UDPConn
	offer := []netip.AddrPort{}
	if len(interfaces) != 0 {
		var lc net.ListenConfig
		if c, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:0"); err == nil {
			socket = c.(*net.UDPConn)
			defer func() {
				if socket != nil {
					_ = socket.Close()
				}
			}()
			port := socket.LocalAddr().(*net.UDPAddr).AddrPort().Port()
			for _, prefix := range interfaces {
				offer = append(offer, netip.AddrPortFrom(prefix.Addr(), port))
				if len(offer) == maxCandidates {
					break
				}
			}
		}
	}
	received, err := exchangeCandidates(ctx, remote.Stream, local, peer, pin, signer, offer)
	if err != nil || socket == nil {
		return nil, err
	}
	ep := selectLAN(interfaces, offer, received)
	if !ep.IsValid() {
		return nil, nil
	}
	d, err := NewProbedDirect(socket, local, peer, pin, signer, func() ProbeCandidates { return ProbeCandidates{LAN: ep} })
	if err != nil {
		return nil, err
	}
	socket = nil // ownership transferred to Direct
	return d, nil
}

func exchangeCandidates(ctx context.Context, st Stream, local, peer protocol.Binding, pin policy.PinnedKey, signer *keys.Identity, offer []netip.AddrPort) ([]netip.AddrPort, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := st.SetDeadline(deadline); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() {
		if st.SetDeadline(time.Now()) != nil {
			_ = st.Close()
		}
	})
	out, err := signCandidates(local, peer, signer, offer)
	var received []netip.AddrPort
	writeFirst := local.Node() < peer.Node()
	if err == nil && writeFirst {
		err = protocol.WriteDatagram(st, out)
	}
	if err == nil {
		received, err = readCandidates(st, local, peer, pin)
	}
	if err == nil && !writeFirst {
		err = protocol.WriteDatagram(st, out)
	}
	if !stop() || ctx.Err() != nil {
		return nil, errHandshake
	}
	if err != nil {
		return nil, err
	}
	return received, st.SetDeadline(time.Time{})
}

func signCandidates(local, peer protocol.Binding, signer *keys.Identity, offer []netip.AddrPort) ([]byte, error) {
	pin, err := signer.PinnedKey()
	if err != nil {
		return nil, err
	}
	doc := candidateDoc{
		Type: candidateType, From: local.Node(), To: peer.Node(),
		FromKey: bindingKey(local), ToKey: bindingKey(peer),
		ExpiresAt: policy.NewTimestamp(time.Now().Add(time.Minute)), LAN: offer,
	}
	raw, err := jcs.Marshal(doc)
	if err != nil {
		return nil, err
	}
	sig, err := policy.SignEd25519(pin, signer.Ed25519Private, raw)
	if err != nil {
		return nil, err
	}
	data, err := policy.NewEnvelope(raw, sig).Canonical()
	if err != nil || len(data) > maxCandidateFrame {
		return nil, errHandshake
	}
	return data, nil
}

func readCandidates(st Stream, local, peer protocol.Binding, pin policy.PinnedKey) ([]netip.AddrPort, error) {
	frame, err := protocol.ReadDatagram(st, make([]byte, maxCandidateFrame))
	if err != nil {
		return nil, err
	}
	env, err := policy.DecodeEnvelope(frame)
	if err != nil {
		return nil, errHandshake
	}
	raw, err := env.Canonical()
	if err != nil || !bytes.Equal(raw, frame) {
		return nil, errHandshake
	}
	d, _, err := identity.Open[candidateDoc](env, identity.Authority{Keys: []policy.PinnedKey{pin}})
	now := time.Now()
	if err != nil || pin.Type != policy.KeyTypeEd25519 || d.Type != candidateType || d.From != peer.Node() || d.To != local.Node() ||
		d.FromKey != bindingKey(peer) || d.ToKey != bindingKey(local) || !local.Valid(now) || !peer.Valid(now) ||
		!now.Before(d.ExpiresAt.Time) || d.ExpiresAt.After(now.Add(2*time.Minute)) || d.LAN == nil || len(d.LAN) > maxCandidates {
		return nil, errHandshake
	}
	for i, ep := range d.LAN {
		if !privateLAN(ep.Addr()) || ep.Port() < 1024 || ep.Port() != d.LAN[0].Port() || slices.Contains(d.LAN[:i], ep) {
			return nil, errHandshake
		}
	}
	return d.LAN, nil
}
