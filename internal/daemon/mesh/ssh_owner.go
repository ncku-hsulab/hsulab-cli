//go:build connect2

package mesh

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sshd"
)

type OwnerSSH struct {
	Noise   noise.Keypair
	Store   *policystore.Store
	Tunnels *sshd.TunnelTable
}

type loginView struct {
	local    docs.Member
	machines map[string]*controlv1.MeshMachine
}

func (g *generation) updateLogins(view *controlv1.MeshView, local docs.Member) {
	v := &loginView{local: local, machines: make(map[string]*controlv1.MeshMachine)}
	for _, m := range view.GetMachines() {
		v.machines[m.GetMachineId()] = m
	}
	g.logins.Store(v)
}

// Owner certificates use the existing "owner" principal. Only a separate
// signed owner-machines grant with explicit account names enables them.
func ownerAccounts(local docs.Member, target authz.Target, peer authz.Peer, now time.Time) []string {
	if peer.Kind != "machine" || peer.Owner == "" || peer.User != peer.Owner || peer.ChainRootKeyID == "" || peer.Owner != local.Policy.Enrollment().Owner {
		return nil
	}
	var out []string
	q := authz.Packet{Source: peer.Binding.Address(), Key: peer.Binding.PublicKey(), Protocol: "TCP", Port: 22, ConnectCertificate: true}
	for _, grant := range local.Policy.Grants() {
		if grant.Grantee.Type != "owner-machines" {
			continue
		}
		for _, account := range grant.SSHAccounts {
			q.Account = account
			if account != "" && target.MatchedGrant(peer, q, now) == grant.ID {
				out = append(out, account)
			}
		}
	}
	return out
}

// ownerLogins returns those of accounts that the owner peer p may use on this machine at now with keys. There are none
// once the owner revoked one of keys, which ends an open connection too.
func ownerLogins(store *policystore.Store, machine string, p authz.Peer, keys, accounts []string, now time.Time) []string {
	idx, err := sshd.BuildIndex(store, now)
	if err != nil || !idx.Enabled || idx.MachineID != machine {
		return nil
	}
	if slices.ContainsFunc(keys, func(k string) bool { return idx.RevokedDeviceKeys.Has(p.User, k) }) {
		return nil
	}
	var out []string
	for _, e := range idx.Entries {
		if e.UserID != p.User || e.RootKeyID != p.ChainRootKeyID || e.GrantID != policystore.GrantOwner {
			continue
		}
		for _, a := range accounts {
			if slices.Contains(e.Accounts, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

func (s *OwnerSSH) start(g *generation) {
	ln, err := g.stack.ListenOverlaySSH()
	if err != nil {
		return
	}
	g.sessions.Go(func() {
		defer ln.Close()
		stop := context.AfterFunc(g.ctx, func() { _ = ln.Close() })
		defer stop()
		slots := make(chan struct{}, 32)
		for {
			conn, e := ln.Accept()
			if e != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				g.sessions.Go(func() { defer func() { <-slots }(); s.serve(g, conn) })
			default:
				_ = conn.Close()
			}
		}
	})
}

func (s *OwnerSSH) serve(g *generation, conn net.Conn) {
	defer conn.Close()
	ip := sshEndpoint(conn.RemoteAddr()).Addr()
	n := g.stack.node
	n.gate.mu.Lock()
	r := n.peers[ip]
	n.gate.mu.Unlock()
	if r == nil || !(SSHGate{Node: n}).attached(ip, r, time.Now()) {
		return
	}
	p := r.peer
	if p.Kind == "web-terminal" {
		if len(s.Noise.Private) == 32 {
			_ = s.serveTerminal(g, conn, r, s.Noise)
		}
		return
	}
	v := g.logins.Load()
	accounts := ownerAccounts(v.local, g.activity.Target(), p, time.Now())
	if len(accounts) == 0 {
		return
	}
	keys := s.Store.MeshLoginKeys(v.machines[p.Binding.Node()], p.User, p.ChainRootKeyID)
	if len(keys) == 0 {
		return
	}
	var approved []string
	allowed := func() bool {
		if !(SSHGate{Node: n}).attached(ip, r, time.Now()) {
			return false
		}
		if !slices.Equal(accounts, ownerAccounts(g.logins.Load().local, g.activity.Target(), p, time.Now())) {
			return false
		}
		matched := ownerLogins(s.Store, g.stack.Binding().Node(), p, keys, accounts, time.Now())
		if len(matched) == 0 {
			return false
		}
		if approved == nil {
			approved = matched
		}
		// OpenSSH chooses the account after handoff. If any previously
		// eligible account was withdrawn, close the socket as well.
		return slices.Equal(approved, matched)
	}
	if !allowed() {
		return
	}
	ctx, cancel := context.WithCancel(g.ctx)
	defer cancel()
	_ = watchSSH(ctx, r.link.done, allowed, conn, func(client, server netip.AddrPort) (func(), error) {
		return s.Tunnels.OpenMeshOwner(client, server, p.User, p.ChainRootKeyID, keys, approved)
	})
}
