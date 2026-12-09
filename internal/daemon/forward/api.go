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

// ConnectSetService implements localapi.ConnectBackend.
func (m *Manager) ConnectSetService(ctx context.Context, req localapi.ConnectServiceToggle) error {
	if req.MachineID == "" {
		return &localapi.Problem{Code: "bad_request", Message: "machineId is required"}
	}
	if req.Service != "" && !names.ValidLabel(req.Service) {
		return &localapi.Problem{Code: "bad_request", Message: errBadName("service", req.Service).Error()}
	}
	key := req.MachineID + "/" + req.Service
	if req.Service == "" {
		key = req.MachineID + "/" + AnyPortService
	}
	if req.LocalPort != 0 {
		if req.LocalPort < 1 || req.LocalPort > 65535 {
			return &localapi.Problem{Code: "bad_request", Message: "the local port must be between 1 and 65535"}
		}
		if err := m.SetLocalPort(key, req.LocalPort); err != nil {
			return err
		}
	}
	return m.SetService(ctx, key, req.Enabled)
}

// ConnectOpenPort implements localapi.ConnectBackend.
func (m *Manager) ConnectOpenPort(ctx context.Context, req localapi.ConnectPort) error {
	if req.MachineID == "" || req.Machine == "" {
		return &localapi.Problem{Code: "bad_request", Message: "machineId and machine are required"}
	}
	if !names.ValidLabel(req.Machine) {
		return &localapi.Problem{Code: "bad_request", Message: errBadName("machine", req.Machine).Error()}
	}
	if err := m.OpenPort(ctx, req.MachineID, req.Machine, req.Port, req.Minutes); err != nil {
		if errors.Is(err, ErrMachineKeyNotOwner) {
			return &localapi.Problem{Code: "machine_key_not_owner", Message: err.Error()}
		}
		return &localapi.Problem{Code: "bad_request", Message: err.Error()}
	}
	return nil
}

// ConnectClosePort implements localapi.ConnectBackend.
func (m *Manager) ConnectClosePort(ctx context.Context, req localapi.ConnectPort) error {
	return m.ClosePort(ctx, req.MachineID, req.Port)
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
