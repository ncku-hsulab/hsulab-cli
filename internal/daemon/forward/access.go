package forward

import (
	"bytes"
	"context"
	"errors"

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
	awaitingDirectory := false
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
			// Without a fresh directory the entry may anchor later: Recheck re-applies this view then.
			awaitingDirectory = awaitingDirectory || errors.Is(err, policystore.ErrTargetDirectoryStale)
			continue
		}
		if err := m.trustTargetKey(e.GetMachineId(), e.GetMachineName(), e.GetNoiseKey()); err != nil {
			m.cfg.Log.Warn("access entry refused", "machine", e.GetMachineId(), "reason", "target_key_changed")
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
	m.lastView = view
	m.awaitingDirectory = awaitingDirectory
	m.mu.Unlock()
	return m.SetAccess(ctx, machines)
}

// errTargetKeyChanged refuses an entry whose machine presents a Noise key other than the pinned one.
var errTargetKeyChanged = errors.New("forward: the machine's Noise key changed since it was trusted")

// trustTargetKey pins a machine's Noise key the first time it is seen (trust on first use) and refuses a later
// key that differs. The changed key waits, unused, until the person confirms it with `hsulab connect trust`.
func (m *Manager) trustTargetKey(machineID, machineName string, key []byte) error {
	pinned, ok := m.state.PinnedTargetKey(machineID)
	if !ok {
		return m.state.PinTargetKey(machineID, key)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if bytes.Equal(pinned, key) {
		delete(m.pendingKeys, machineID)
		delete(m.keyAlerts, machineID)
		return nil
	}
	m.pendingKeys[machineID] = append([]byte(nil), key...)
	m.keyAlerts[machineID] = keyChangedMessage(machineName)
	return errTargetKeyChanged
}

// keyChangedMessage is what the person sees when a machine's key changed: why the connection stopped and how to
// trust the new key on purpose.
func keyChangedMessage(machineName string) string {
	return "機器 " + machineName + " 的加密金鑰與先前信任的不同。這可能是重新安裝或重設，也可能有人冒充這台機器，因此已停止連線。" +
		"若確認是你本人重新安裝了這台機器，請執行：hsulab connect trust " + machineName
}
