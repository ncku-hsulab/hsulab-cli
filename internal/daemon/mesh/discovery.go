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
	candidateType     = "hsulab.mesh-candidates/2"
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
	candidateSet
}

type candidateSet struct {
	Mapped *netip.AddrPort  `json:"mapped,omitempty"`
	LAN    []netip.AddrPort `json:"lan"`
}

func bindingKey(b protocol.Binding) string {
	k := b.PublicKey()
	return policy.EncodeBase64URL(k[:])
}

// DiscoverDirect is a symmetric, optional step after authentication and before
// any WireGuard traffic. Both participants must agree to exchange candidates.
// No common path is a successful relay-only result. On framing or authentication
// error the caller must retire the stream. On success the caller owns Direct.
func DiscoverDirect(ctx context.Context, local protocol.Binding, remote PeerStream, pin policy.PinnedKey, signer *keys.Identity, stunServer string) (*Direct, error) {
	if remote.Stream == nil || remote.Peer.Revoked || remote.Direct != nil || signer == nil || len(signer.Ed25519Private) != ed25519.PrivateKeySize {
		return nil, errHandshake
	}
	peer := remote.Peer.Binding
	if !local.Valid(time.Now()) || !peer.Valid(time.Now()) || local.Node() == peer.Node() || ctx.Err() != nil {
		return nil, errHandshake
	}
	interfaces := lanInterfaces()
	var socket *net.UDPConn
	offer := candidateSet{LAN: []netip.AddrPort{}}
	if len(interfaces) != 0 || stunServer != "" {
		var lc net.ListenConfig
		if c, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:0"); err == nil {
			socket = c.(*net.UDPConn)
			defer func() {
				if socket != nil {
					_ = socket.Close()
				}
			}()
			if stunServer != "" {
				mapped := discoverMapped(ctx, socket, stunServer)
				if publicCandidate(mapped) {
					offer.Mapped = &mapped
				}
			}
			port := socket.LocalAddr().(*net.UDPAddr).AddrPort().Port()
			for _, prefix := range interfaces {
				offer.LAN = append(offer.LAN, netip.AddrPortFrom(prefix.Addr(), port))
				if len(offer.LAN) == maxCandidates {
					break
				}
			}
		}
	}
	received, err := exchangeCandidates(ctx, remote.Stream, local, peer, pin, signer, offer)
	if err != nil || socket == nil {
		return nil, err
	}
	paths := ProbeCandidates{LAN: selectLAN(interfaces, offer.LAN, received.LAN)}
	if offer.Mapped != nil && received.Mapped != nil && *offer.Mapped != *received.Mapped {
		paths.Punch = *received.Mapped
	}
	if !paths.LAN.IsValid() && !paths.Punch.IsValid() {
		return nil, nil
	}
	d, err := NewProbedDirect(socket, local, peer, pin, signer, func() ProbeCandidates { return paths })
	if err != nil {
		return nil, err
	}
	socket = nil // ownership transferred to Direct
	return d, nil
}

func exchangeCandidates(ctx context.Context, st Stream, local, peer protocol.Binding, pin policy.PinnedKey, signer *keys.Identity, offer candidateSet) (candidateSet, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := st.SetDeadline(deadline); err != nil {
		return candidateSet{}, err
	}
	stop := context.AfterFunc(ctx, func() {
		if st.SetDeadline(time.Now()) != nil {
			_ = st.Close()
		}
	})
	out, err := signCandidates(local, peer, signer, offer)
	var received candidateSet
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
		return candidateSet{}, errHandshake
	}
	if err != nil {
		return candidateSet{}, err
	}
	return received, st.SetDeadline(time.Time{})
}

func signCandidates(local, peer protocol.Binding, signer *keys.Identity, offer candidateSet) ([]byte, error) {
	pin, err := signer.PinnedKey()
	if err != nil {
		return nil, err
	}
	doc := candidateDoc{
		Type: candidateType, From: local.Node(), To: peer.Node(),
		FromKey: bindingKey(local), ToKey: bindingKey(peer),
		ExpiresAt: policy.NewTimestamp(time.Now().Add(time.Minute)), candidateSet: offer,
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

func readCandidates(st Stream, local, peer protocol.Binding, pin policy.PinnedKey) (candidateSet, error) {
	frame, err := protocol.ReadDatagram(st, make([]byte, maxCandidateFrame))
	if err != nil {
		return candidateSet{}, err
	}
	env, err := policy.DecodeEnvelope(frame)
	if err != nil {
		return candidateSet{}, errHandshake
	}
	raw, err := env.Canonical()
	if err != nil || !bytes.Equal(raw, frame) {
		return candidateSet{}, errHandshake
	}
	d, _, err := identity.Open[candidateDoc](env, identity.Authority{Keys: []policy.PinnedKey{pin}})
	now := time.Now()
	if err != nil || pin.Type != policy.KeyTypeEd25519 || d.Type != candidateType || d.From != peer.Node() || d.To != local.Node() ||
		d.FromKey != bindingKey(peer) || d.ToKey != bindingKey(local) || !local.Valid(now) || !peer.Valid(now) ||
		!now.Before(d.ExpiresAt.Time) || d.ExpiresAt.After(now.Add(2*time.Minute)) || d.LAN == nil || len(d.LAN) > maxCandidates {
		return candidateSet{}, errHandshake
	}
	for i, ep := range d.LAN {
		if !privateLAN(ep.Addr()) || ep.Port() < 1024 || ep.Port() != d.LAN[0].Port() || slices.Contains(d.LAN[:i], ep) {
			return candidateSet{}, errHandshake
		}
	}
	if d.Mapped != nil && !publicCandidate(*d.Mapped) {
		return candidateSet{}, errHandshake
	}
	return d.candidateSet, nil
}

// STUN only supplies a candidate. A separate challenge signed by the
// enrolled peer must succeed before any WireGuard traffic takes this path.
func publicCandidate(ep netip.AddrPort) bool {
	a := ep.Addr()
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() || ep.Port() < 1024 {
		return false
	}
	ip := a.As4()
	return ip[0] != 0 && ip[0] < 224 && (ip[0] != 100 || ip[1] < 64 || ip[1] > 127)
}
