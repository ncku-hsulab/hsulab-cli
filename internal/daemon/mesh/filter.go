//go:build connect2

package mesh

import (
	"encoding/binary"
	"io"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

// Parse only complete host packets. Never guess transport ports for fragments,
// IP options, IPv6 extension chains or malformed headers.
func packet(raw []byte, local netip.Addr) (authz.Packet, bool) {
	var q authz.Packet
	if len(raw) < 20 {
		return q, false
	}
	var proto byte
	var body []byte
	switch raw[0] >> 4 {
	case 4:
		if raw[0] != 0x45 || int(binary.BigEndian.Uint16(raw[2:])) != len(raw) || binary.BigEndian.Uint16(raw[6:])&0xbfff != 0 || netip.AddrFrom4([4]byte(raw[16:20])) != local {
			return q, false
		}
		q.Source = netip.AddrFrom4([4]byte(raw[12:16]))
		proto, body = raw[9], raw[20:]
	case 6:
		if len(raw) < 40 || int(binary.BigEndian.Uint16(raw[4:])) != len(raw)-40 || netip.AddrFrom16([16]byte(raw[24:40])) != local {
			return q, false
		}
		q.Source = netip.AddrFrom16([16]byte(raw[8:24]))
		proto, body = raw[6], raw[40:]
	default:
		return q, false
	}
	if len(body) < 8 {
		return q, false
	}
	switch proto {
	case 6:
		if len(body) < 20 || body[12]>>4 < 5 || int(body[12]>>4)*4 > len(body) {
			return q, false
		}
		q.Protocol = "TCP"
	case 17:
		if int(binary.BigEndian.Uint16(body[4:])) != len(body) {
			return q, false
		}
		q.Protocol = "UDP"
	case 1, 58:
		if body[1] != 0 {
			return q, false
		}
		if (proto == 1 && local.Is4() && (body[0] == 8 || body[0] == 0)) || (proto == 58 && local.Is6() && (body[0] == 128 || body[0] == 129)) {
			q.Protocol = "ICMP_ECHO"
			return q, true
		}
		return q, false
	default:
		return q, false
	}
	q.Port = binary.BigEndian.Uint16(body[2:])
	return q, q.Port != 0
}

type filteredTUN struct {
	tun.Device
	local    protocol.Binding
	mu       sync.Mutex
	ssh      *overlayListener
	flows    flowTable
	used     map[string]time.Time
	activity *Activity
	peers    map[netip.Addr]*remote
	policy   func() authz.Target
}

// The caller already validated the fixed IP header and transport length.
func transportBody(raw []byte) []byte {
	if raw[0]>>4 == 4 {
		return raw[20:]
	}
	return raw[40:]
}

// Read observes the local stack before WireGuard encrypts its packets.
// Zero sizes are skipped by the WireGuard batch reader.
func (t *filteredTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.Device.Read(bufs, sizes, offset)
	if n == 0 {
		return n, err
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, size := range sizes[:n] {
		if offset < 0 || size < 20 || offset > len(bufs[i])-size || !t.local.Valid(now) {
			sizes[i] = 0
			continue
		}
		raw := bufs[i][offset : offset+size]
		dst := netip.AddrFrom4([4]byte(raw[16:20]))
		if raw[0]>>4 == 6 && len(raw) >= 40 {
			dst = netip.AddrFrom16([16]byte(raw[24:40]))
		}
		q, ok := packet(raw, dst)
		r := t.peers[dst]
		if !ok || q.Source != t.local.Address() || r == nil || r.revoked.Load() || r.peer.Revoked || !r.peer.Binding.Valid(now) {
			sizes[i] = 0
			continue
		}
		p := flowFor(dst, r.peer.Binding.PublicKey(), q.Protocol, transportBody(raw), true)
		if q.Protocol == "ICMP_ECHO" || p.local != 0 {
			t.flows.sent(p, now)
		}
	}
	return n, err
}

func (t *filteredTUN) Write(bufs [][]byte, offset int) (int, error) {
	for i, buf := range bufs {
		if offset < 0 || offset >= len(buf) {
			continue
		}
		raw := buf[offset:]
		q, ok := packet(raw, t.local.Address())
		if !ok {
			continue
		}
		t.mu.Lock()
		r := t.peers[q.Source]
		ssh := t.ssh
		t.mu.Unlock()
		if r == nil || r.revoked.Load() {
			continue
		}
		sink := t.Device
		if q.Protocol == "TCP" && q.Port == 22 {
			// Never fall through to a system sshd, even during shutdown.
			if ssh == nil {
				continue
			}
			sink = ssh.sink
		}
		q.Key = r.peer.Binding.PublicKey()
		now := time.Now()
		p := flowFor(q.Source, q.Key, q.Protocol, transportBody(raw), false)
		id, allowed := t.match(r, q, p, now)
		if !allowed || r.revoked.Load() {
			continue
		}
		if n, err := sink.Write(bufs[i:i+1], offset); err != nil {
			return i, err
		} else if n == 0 {
			return i, io.ErrShortWrite
		}
		if id == "" {
			continue
		}
		if t.activity != nil {
			t.activity.record(t.local.Node(), id, now)
		} else {
			t.mu.Lock()
			if now.Unix() > t.used[id].Unix() {
				t.used[id] = now
			}
			t.mu.Unlock()
		}
	}
	return len(bufs), nil
}

// A tracked reply never consumes or refreshes an unrelated inbound grant.
func (t *filteredTUN) match(r *remote, q authz.Packet, flow flowPacket, now time.Time) (string, bool) {
	p := t.policy()
	t.mu.Lock()
	defer t.mu.Unlock()
	if p.Machine() != t.local.Node() || !t.local.Valid(now) || r.revoked.Load() || r.peer.Revoked || !r.peer.Binding.Matches(q.Source, q.Key, now) {
		return "", false
	}
	if (q.Protocol != "TCP" || q.Port != 22) && t.flows.reply(flow, now) {
		return "", true
	}
	if flow.echoReply {
		return "", false
	}
	if t.activity == nil {
		p.Activity = t.used
	}
	id := p.MatchedGrant(r.peer, q, now)
	if id == "" {
		return "", false
	}
	// Reserve before delivery: a fast UDP server can reply concurrently
	// with Write. At capacity never deliver an untracked inbound request.
	if q.Protocol == "UDP" && !t.flows.save(flow.flowKey, flowState{inboundUDP: true, until: now.Add(udpLifetime)}) {
		return "", false
	}
	return id, true
}
