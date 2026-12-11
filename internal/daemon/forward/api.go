package forward

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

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

// ConnectMachineAddress implements localapi.ConnectBackend. A machine the access view lists gets its address and the
// view's name. The owner account may also name a machine outside the view (see requestAddress); anyone else gets
// forbidden for it.
func (m *Manager) ConnectMachineAddress(ctx context.Context, req localapi.ConnectMachineRef) (localapi.ConnectMachineAddress, error) {
	if req.MachineID == "" {
		return localapi.ConnectMachineAddress{}, &localapi.Problem{Code: "bad_request", Message: "machineId is required"}
	}
	p, _ := localapi.PeerFrom(ctx)
	addr, err := m.requestAddress(ctx, req.MachineID, req.Machine, p.Owner)
	if err != nil {
		return localapi.ConnectMachineAddress{}, connectProblem(err)
	}
	return localapi.ConnectMachineAddress{Machine: addr.Machine, Address: addr.Addr.String(), Host: addr.Host}, nil
}

// ConnectReleaseAddress implements localapi.ConnectBackend: the owner has no port left on a machine outside the view, so
// its requested name is dropped.
func (m *Manager) ConnectReleaseAddress(ctx context.Context, req localapi.ConnectMachineRef) error {
	if req.MachineID == "" {
		return &localapi.Problem{Code: "bad_request", Message: "machineId is required"}
	}
	p, _ := localapi.PeerFrom(ctx)
	return connectProblem(m.releaseAddress(ctx, req.MachineID, p.Owner))
}

// ConnectPortListener implements localapi.ConnectPortBackend. It opens the listener of an owner port on the machine's
// own loopback address, so a privileged port (below 1024 on Unix) can be bound: the agent accepts on the socket it is
// passed. Only the owner account may ask, and only for a machine the owner may open: one in the access view that the
// owner owns, or one the owner named outside the view. The address is the one hsulabd allocated, never the caller's.
func (m *Manager) ConnectPortListener(ctx context.Context, req localapi.ConnectPortRequest) (net.Listener, error) {
	if req.MachineID == "" || req.Port < 1 || req.Port > 65535 {
		return nil, &localapi.Problem{Code: "bad_request", Message: "machineId and a port from 1 to 65535 are required"}
	}
	p, _ := localapi.PeerFrom(ctx)
	if !p.Owner {
		return nil, &localapi.Problem{Code: "forbidden", Message: "只有機器的擁有者可以開啟連接埠"}
	}
	m.mu.Lock()
	mc, inView := m.access[req.MachineID]
	m.mu.Unlock()
	if inView && !mc.Owner {
		return nil, &localapi.Problem{Code: "forbidden", Message: "只有機器的擁有者可以開啟連接埠"}
	}
	if !inView {
		if _, named := m.state.Snapshot().Requested[req.MachineID]; !named {
			return nil, &localapi.Problem{Code: "machine_not_requested", Message: "這台機器不在存取清單中，請先為它要求一個名稱"}
		}
	}
	addr, err := m.state.MachineAddress(req.MachineID)
	if err != nil {
		return nil, err
	}
	if err := m.Reconcile(ctx); err != nil {
		m.cfg.Log.Info("reconcile before owner port listen", "error", err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", netip.AddrPortFrom(addr, uint16(req.Port)).String())
	if err != nil {
		return nil, &localapi.Problem{Code: localapi.PortListenCode(err), Message: err.Error()}
	}
	return ln, nil
}

// connectProblem turns the address errors into the codes the local API answers with.
func connectProblem(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrForbidden):
		return &localapi.Problem{Code: "forbidden", Message: "只有機器的擁有者可以為存取清單以外的機器開啟連接埠"}
	case errors.Is(err, ErrNameTaken):
		return &localapi.Problem{Code: "machine_name_taken", Message: "這個名稱已被另一台機器使用"}
	}
	return err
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
