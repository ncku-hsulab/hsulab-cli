//go:build connect2

package mesh

import (
	"errors"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"

	"github.com/ncku-hsulab/hsulab-cli/internal/names"
)

// DNSMachine pairs a verified directory entry with its signed receiving policy.
type DNSMachine struct {
	Peer   authz.Peer
	Target authz.Target
}

// DNSView is an immutable snapshot for one local identity. The caller supplies
// the current verified directory keyed by unique lowercase machine labels on
// each query. Labels need not be node IDs.
type DNSView struct {
	Local    authz.Peer
	Machines map[string]DNSMachine
}

// Answer handles one wire-format question after search-domain expansion.
// Drop malformed packets. No forwarding, activity updates or positive caching.
func (v DNSView) Answer(query []byte, now time.Time) ([]byte, error) {
	return answerDNS(query, func(label string) netip.Addr {
		m := v.Machines[label]
		b := m.Peer.Binding
		if m.Peer.Revoked || !b.Valid(now) || b.Node() != m.Target.Machine() || !m.Target.Visible(v.Local, now) {
			return netip.Addr{}
		}
		return b.Address()
	})
}

func answerDNS(query []byte, lookup func(string) netip.Addr) ([]byte, error) {
	var parser dnsmessage.Parser
	h, err := parser.Start(query)
	if err != nil {
		return nil, err
	}
	q, err := parser.Question()
	if err != nil || h.Response || h.Truncated || h.OpCode != 0 || !errors.Is(parser.SkipQuestion(), dnsmessage.ErrSectionDone) {
		return nil, errors.New("expected one DNS question")
	}
	reply := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired},
		Questions: []dnsmessage.Question{q},
	}
	label, internal := strings.CutSuffix(strings.ToLower(q.Name.String()), ".hsulab.internal.")
	if !internal || q.Class != dnsmessage.ClassINET {
		reply.RCode = dnsmessage.RCodeRefused
		return reply.Pack()
	}
	reply.Authoritative = true
	// Without an SOA a resolver picks its own negative lifetime, a minute on macOS, and keeps saying
	// "unknown host" after the peer's link is back. One second is the shortest a resolver accepts.
	zone := dnsmessage.MustNewName("hsulab.internal.")
	reply.Authorities = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: zone, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeSOA, TTL: 1},
		Body:   &dnsmessage.SOAResource{NS: zone, MBox: zone, Serial: 1, Refresh: 60, Retry: 60, Expire: 60, MinTTL: 1},
	}}
	var ip netip.Addr
	if names.ValidLabel(label) {
		ip = lookup(label)
	}
	if !ip.IsValid() {
		reply.RCode = dnsmessage.RCodeNameError
		return reply.Pack()
	}

	// Only advertise the signed family. Other types get NOERROR/NODATA.

	record := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: 0}}
	switch {
	case q.Type == dnsmessage.TypeA && ip.Is4():
		record.Body = &dnsmessage.AResource{A: ip.As4()}
	case q.Type == dnsmessage.TypeAAAA && ip.Is6():
		record.Body = &dnsmessage.AAAAResource{AAAA: ip.As16()}
	default:
		return reply.Pack()
	}
	reply.Answers, reply.Authorities = []dnsmessage.Resource{record}, nil
	return reply.Pack()
}
