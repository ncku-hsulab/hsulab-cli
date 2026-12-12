//go:build connect2

package mesh

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// The device has one pinned local address. Canonicalize ports from its
// perspective in both directions; never match across WireGuard identities.
type flowKey struct {
	ip            netip.Addr
	key           [32]byte
	proto         string
	local, remote uint16
}

type flowPacket struct {
	flowKey
	flags     byte
	seq, ack  uint32
	echoReply bool
}

func flowFor(ip netip.Addr, key [32]byte, proto string, body []byte, outgoing bool) flowPacket {
	p := flowPacket{flowKey: flowKey{ip: ip, key: key, proto: proto}}
	if proto == "ICMP_ECHO" {
		p.local = binary.BigEndian.Uint16(body[4:])
		p.remote = binary.BigEndian.Uint16(body[6:])
		p.echoReply = body[0] == 0 || body[0] == 129
		return p
	}
	p.local = binary.BigEndian.Uint16(body)
	p.remote = binary.BigEndian.Uint16(body[2:])
	if !outgoing {
		p.local, p.remote = p.remote, p.local
	}
	if proto == "TCP" {
		p.flags = body[13]
		p.seq = binary.BigEndian.Uint32(body[4:])
		p.ack = binary.BigEndian.Uint32(body[8:])
	}
	return p
}

const (
	maxFlows    = 8192
	udpLifetime = 30 * time.Second
	tcpFIN      = 0x01
	tcpSYN      = 0x02
	tcpRST      = 0x04
	tcpACK      = 0x10
)

type flowState struct {
	until                                        time.Time
	synAck                                       uint32
	established, inboundUDP, localFIN, remoteFIN bool
}

// Access under filteredTUN.mu. Sweep on traffic rather than running a timer
// per device; an individual lookup always enforces its exact deadline.
type flowTable struct {
	entries map[flowKey]flowState
	sweep   time.Time
}

func (f *flowTable) lookup(k flowKey, now time.Time) (flowState, bool) {
	if !now.Before(f.sweep) {
		for key, state := range f.entries {
			if !now.Before(state.until) {
				delete(f.entries, key)
			}
		}
		f.sweep = now.Add(5 * time.Second)
	}
	s, ok := f.entries[k]
	if ok && !now.Before(s.until) {
		delete(f.entries, k)
		return flowState{}, false
	}
	return s, ok
}

func (f *flowTable) save(k flowKey, s flowState) bool {
	if f.entries == nil {
		f.entries = make(map[flowKey]flowState)
	}
	if len(f.entries) >= maxFlows {
		if _, ok := f.entries[k]; !ok {
			return false
		}
	}
	f.entries[k] = s
	return true
}

func (t *filteredTUN) revokeFlows(ip netip.Addr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k := range t.flows.entries {
		if k.ip == ip {
			delete(t.flows.entries, k)
		}
	}
}

func (f *flowTable) sent(p flowPacket, now time.Time) {
	s, ok := f.lookup(p.flowKey, now)
	switch p.proto {
	case "ICMP_ECHO":
		if !p.echoReply {
			f.save(p.flowKey, flowState{until: now.Add(30 * time.Second)})
		}
	case "UDP":
		// A response sent by our server must retain the inbound direction.
		s.until = now.Add(udpLifetime)
		f.save(p.flowKey, s)
	case "TCP":
		if p.flags&(tcpSYN|tcpACK|tcpFIN|tcpRST) == tcpSYN {
			f.save(p.flowKey, flowState{until: now.Add(time.Minute), synAck: p.seq + 1})
		} else if ok && p.flags&tcpSYN == 0 {
			f.advanceTCP(p, s, true, now)
		}
	}
}

// Only an outbound SYN can establish a return path. The local TCP stack
// still validates receive windows, sequence numbers and checksums.
func (f *flowTable) reply(p flowPacket, now time.Time) bool {
	s, ok := f.lookup(p.flowKey, now)
	if !ok {
		return false
	}
	switch p.proto {
	case "ICMP_ECHO":
		if !p.echoReply {
			return false
		}
		delete(f.entries, p.flowKey)
	case "UDP":
		if s.inboundUDP {
			return false
		}
		s.until = now.Add(udpLifetime)
		f.entries[p.flowKey] = s
	case "TCP":
		if !s.established || p.flags&tcpSYN != 0 {
			flags := p.flags & (tcpACK | tcpSYN | tcpRST | tcpFIN)
			if p.ack != s.synAck || (flags != tcpACK|tcpSYN && flags != tcpACK|tcpRST) {
				return false
			}
			s.established = true
		} else if p.flags&(tcpACK|tcpRST) == 0 {
			return false
		}
		f.advanceTCP(p, s, false, now)
	default:
		return false
	}
	return true
}

func (f *flowTable) advanceTCP(p flowPacket, s flowState, outgoing bool, now time.Time) {
	if p.flags&tcpRST != 0 || (s.localFIN && s.remoteFIN && p.flags&(tcpFIN|tcpACK) == tcpACK) {
		delete(f.entries, p.flowKey)
		return
	}
	if p.flags&tcpFIN != 0 {
		if outgoing {
			s.localFIN = true
		} else {
			s.remoteFIN = true
		}
	}
	if s.localFIN || s.remoteFIN {
		s.until = now.Add(2 * time.Minute)
	} else if s.established {
		s.until = now.Add(24 * time.Hour)
	}
	f.entries[p.flowKey] = s
}
