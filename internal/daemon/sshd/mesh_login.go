//go:build connect2

package sshd

import (
	"errors"
	"net/netip"
	"slices"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// OpenMeshOwner binds this one OpenSSH socket to an authenticated personal
// machine. The actual login key and account arrive later, inside SSH.
func (t *TunnelTable) OpenMeshOwner(client, server netip.AddrPort, user, root string, keys, accounts []string) (func(), error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	client, server = normalize(client), normalize(server)
	_, busy := t.open[client]
	if !t.active || busy || user == "" || root == "" || len(keys) == 0 || len(accounts) == 0 || !client.Addr().IsLoopback() || !server.Addr().IsLoopback() || client.Port() == 0 || server.Port() == 0 || client == server {
		return nil, errors.New("sshd: unavailable mesh login")
	}
	t.open[client] = TunnelEntry{Client: client, Server: server, UserID: user, RootKeyID: root, GrantID: policystore.GrantOwner, Opened: t.now().UTC(), Mesh: &MeshLogin{Keys: slices.Clone(keys), Accounts: slices.Clone(accounts)}}
	if err := t.writeLocked(); err != nil {
		delete(t.open, client)
		return nil, err
	}
	return func() { t.Close(client) }, nil
}
