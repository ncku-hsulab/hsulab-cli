package forward

import (
	"context"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
	"github.com/ncku-hsulab/hsulab-cli/internal/names"
)

// ApplyAccessView applies the access view the relay pushes on the control stream (PROTOCOL S6). It
// is the only source of persistent mounts. Each entry is checked against its genesis policy before
// it can mount anything: the genesis must be version 1 of that machine, signed by the chains it
// pins, and must name the Noise key the entry carries. A refused entry is skipped and logged by
// code; the others still apply. Older views are ignored, and renames arrive as a new view, so the
// hosts block follows without moving listeners.
func (m *Manager) ApplyAccessView(ctx context.Context, view *controlv1.AccessView) error {
	m.mu.Lock()
	stale := view.GetVersion() < m.accessVer
	m.mu.Unlock()
	if stale {
		return nil
	}
	machines := make([]Machine, 0, len(view.GetEntries()))
	for _, e := range view.GetEntries() {
		if e.GetMachineId() == "" || !names.ValidLabel(e.GetMachineName()) {
			m.cfg.Log.Warn("access entry refused", "reason", "entry_invalid")
			continue
		}
		if m.cfg.MachineID != nil && e.GetMachineId() == m.cfg.MachineID() {
			continue
		}
		if err := m.cfg.Policy.VerifyTarget(e.GetMachineId(), e.GetGenesisPolicy(), e.GetNoiseKey()); err != nil {
			m.cfg.Log.Warn("access entry refused", "machine", e.GetMachineId(), "reason", policy.CodeOf(err))
			continue
		}
		mc := Machine{
			ID: e.GetMachineId(), Name: e.GetMachineName(),
			Owner:    e.GetGrantId() == policystore.GrantOwner,
			GrantID:  e.GetGrantId(),
			NoiseKey: append([]byte(nil), e.GetNoiseKey()...),
		}
		for _, s := range e.GetServices() {
			if !names.ValidLabel(s.GetName()) || s.GetPort() < 1 || s.GetPort() > 65535 {
				continue
			}
			// Per-person mounts (D10): the owner turned this service off, so it is not auto-mounted.
			if !s.GetEnabled() {
				continue
			}
			mc.Services = append(mc.Services, Service{Name: s.GetName(), Port: int(s.GetPort()), GrantID: e.GetGrantId()})
		}
		machines = append(machines, mc)
	}
	m.mu.Lock()
	m.accessVer = view.GetVersion()
	m.mu.Unlock()
	return m.SetAccess(ctx, machines)
}
