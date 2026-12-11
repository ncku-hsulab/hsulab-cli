package forward

import (
	"context"
	"errors"
	"sort"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/names"
)

// ErrForbidden means the caller may not name a machine outside the access view: only the owner account may.
var ErrForbidden = errors.New("forward: only the owner may name a machine outside the access view")

// ErrNameTaken means the requested name already belongs to a different machine.
var ErrNameTaken = errors.New("forward: name is used by another machine")

// requestAddress gives a machine its address and hosts name. A machine the access view lists keeps the view's name. For
// the owner account only, any other machine (this computer included) is named as the owner asks and kept until the
// owner releases its last port; a name already used by a different machine is refused.
func (m *Manager) requestAddress(ctx context.Context, machineID, name string, owner bool) (Address, error) {
	m.mu.Lock()
	_, inView := m.access[machineID]
	m.mu.Unlock()
	if inView {
		return m.MachineAddress(ctx, machineID)
	}
	if !owner {
		return Address{}, ErrForbidden
	}
	if !names.ValidLabel(name) {
		return Address{}, &localapi.Problem{Code: "bad_name", Message: errBadName("machine", name).Error()}
	}
	if err := m.claimName(machineID, name); err != nil {
		return Address{}, err
	}
	addr, err := m.state.MachineAddress(machineID)
	if err != nil {
		return Address{}, err
	}
	if err := m.Reconcile(ctx); err != nil {
		m.cfg.Log.Info("reconcile after address request", "error", err)
	}
	return Address{Machine: name, Addr: addr, Host: name + "." + Suffix}, nil
}

// claimName records that machineID answers to name, unless another machine already has that name in the access view or
// among the requested machines. The check and the save happen under the manager's lock, so two requests cannot both
// claim a name.
func (m *Manager) claimName(machineID, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, mc := range m.access {
		if id != machineID && mc.Name == name {
			return ErrNameTaken
		}
	}
	for id, n := range m.state.Snapshot().Requested {
		if id != machineID && n == name {
			return ErrNameTaken
		}
	}
	return m.state.Update(func(st *State) {
		if st.Requested == nil {
			st.Requested = map[string]string{}
		}
		st.Requested[machineID] = name
	})
}

// releaseAddress drops the requested name of a machine, when the owner has no port left on it. Its address stays
// allocated to it. A machine the view lists keeps its name.
func (m *Manager) releaseAddress(ctx context.Context, machineID string, owner bool) error {
	if !owner {
		return ErrForbidden
	}
	if _, ok := m.state.Snapshot().Requested[machineID]; !ok {
		return nil
	}
	if err := m.state.Update(func(st *State) { delete(st.Requested, machineID) }); err != nil {
		return err
	}
	return m.Reconcile(ctx)
}

// pruneRequested drops the requested names the access view now supersedes: a machine the view lists, or a name the view
// gives to another machine. It writes the state only when something is dropped.
func (m *Manager) pruneRequested(machines []Machine) error {
	inView := map[string]bool{}
	viewNames := map[string]bool{}
	for _, mc := range machines {
		inView[mc.ID] = true
		viewNames[mc.Name] = true
	}
	drop := false
	for id, name := range m.state.Snapshot().Requested {
		if inView[id] || viewNames[name] {
			drop = true
		}
	}
	if !drop {
		return nil
	}
	return m.state.Update(func(st *State) {
		for id, name := range st.Requested {
			if inView[id] || viewNames[name] {
				delete(st.Requested, id)
			}
		}
	})
}

// sortedRequested returns the requested machine IDs in order, so the hosts block is stable.
func sortedRequested(req map[string]string) []string {
	ids := make([]string, 0, len(req))
	for id := range req {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
