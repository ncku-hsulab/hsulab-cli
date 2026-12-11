package forward

import (
	"context"
	"errors"
	"fmt"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/names"
)

// Manager implements localapi.ConnectBackend: the local API is the only way the CLI changes
// mounts. Each method converts the request and calls the manager.

// ConnectStatus implements localapi.ConnectBackend.
func (m *Manager) ConnectStatus(context.Context) (localapi.ConnectStatus, error) {
	return m.Status(), nil
}

// ConnectSetAccess implements localapi.ConnectBackend. It is a manual refresh from the CLI and never
// changes mounts: a CLI snapshot carries no verified Noise keys, so the access view the relay pushes
// (ApplyAccessView) stays the only authority. The snapshot is still validated, so a malformed
// refresh is reported to the user.
func (m *Manager) ConnectSetAccess(_ context.Context, req localapi.ConnectAccess) error {
	for _, mc := range req.Machines {
		if mc.ID == "" {
			return &localapi.Problem{Code: "bad_request", Message: "every machine needs an id and a name"}
		}
		if err := checkMachineNames(mc.Name, nil); err != nil {
			return &localapi.Problem{Code: "bad_request", Message: err.Error()}
		}
		for _, s := range mc.Services {
			if !names.ValidLabel(s.Name) || s.Port < 1 || s.Port > 65535 {
				return &localapi.Problem{Code: "bad_request", Message: "every service needs a name (letters, digits and hyphens) and a port between 1 and 65535"}
			}
		}
	}
	return nil
}

// ConnectSetService implements localapi.ConnectBackend: it switches one declared service's mount on or off.
func (m *Manager) ConnectSetService(ctx context.Context, req localapi.ConnectServiceToggle) error {
	if req.MachineID == "" {
		return &localapi.Problem{Code: "bad_request", Message: "machineId is required"}
	}
	if !names.ValidLabel(req.Service) {
		return &localapi.Problem{Code: "bad_request", Message: errBadName("service", req.Service).Error()}
	}
	return m.SetService(ctx, req.MachineID+"/"+req.Service, req.Enabled)
}

// ConnectMachineAddress implements localapi.ConnectBackend. Only machines in the access view get an address, so the
// local API cannot be used to name arbitrary machines.
func (m *Manager) ConnectMachineAddress(ctx context.Context, req localapi.ConnectMachineRef) (localapi.ConnectMachineAddress, error) {
	if req.MachineID == "" {
		return localapi.ConnectMachineAddress{}, &localapi.Problem{Code: "bad_request", Message: "machineId is required"}
	}
	addr, err := m.MachineAddress(ctx, req.MachineID)
	if errors.Is(err, ErrNotReachable) {
		return localapi.ConnectMachineAddress{}, &localapi.Problem{Code: "machine_not_found", Message: "no reachable machine with this id; refresh with hsulab connect sync"}
	}
	if err != nil {
		return localapi.ConnectMachineAddress{}, err
	}
	return localapi.ConnectMachineAddress{Machine: addr.Machine, Address: addr.Addr.String(), Host: addr.Host}, nil
}

// ConnectTrust implements localapi.ConnectBackend: the person confirmed a machine's changed Noise key. The waiting
// key is pinned and the last access view is applied again, so the machine's mounts come back.
func (m *Manager) ConnectTrust(ctx context.Context, req localapi.ConnectTrust) error {
	if req.MachineID == "" {
		return &localapi.Problem{Code: "bad_request", Message: "machineId is required"}
	}
	m.mu.Lock()
	key, ok := m.pendingKeys[req.MachineID]
	view := m.lastView
	m.mu.Unlock()
	if !ok {
		return &localapi.Problem{Code: "no_changed_key", Message: "這台機器沒有等待確認的新金鑰，不需要信任"}
	}
	if err := m.state.PinTargetKey(req.MachineID, key); err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.pendingKeys, req.MachineID)
	delete(m.keyAlerts, req.MachineID)
	m.mu.Unlock()
	if view != nil {
		return m.ApplyAccessView(ctx, view)
	}
	return nil
}

// errNoKey means the access snapshot carried no Noise key for the machine.
var errNoKey = errors.New("forward: target Noise key unknown")

// targetKey returns the pinned Noise key of machineID from the access snapshot, unless a
// TargetKeys source was configured.
func (m *Manager) targetKey(ctx context.Context, machineID string) ([]byte, error) {
	if m.cfg.Keys != nil {
		return m.cfg.Keys.TargetNoiseKey(ctx, machineID)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	mc, ok := m.access[machineID]
	if !ok || len(mc.NoiseKey) == 0 {
		return nil, fmt.Errorf("%w: %s", errNoKey, machineID)
	}
	return append([]byte(nil), mc.NoiseKey...), nil
}
