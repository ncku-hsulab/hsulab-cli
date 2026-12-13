package forward

import (
	"context"
	"errors"
	"net/netip"
	"os"
)

// Cleanup runs after service shutdown. With no desired mounts the normal
// reconciler removes the hosts block and releases only recorded aliases.
func Cleanup(ctx context.Context, cfg Config) error {
	if _, err := os.Stat(stateFile(cfg.StateDir)); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if cfg.Root != "" && cfg.Root != "/" && cfg.Net == nil {
		// Never operate on the real loopback interface or DNS cache for a staged root.
		cfg.Net = NewSystemNet("offline")
	}
	m, err := NewManager(cfg)
	if err != nil {
		return err
	}
	return m.Reconcile(ctx)
}

func (m *Manager) boot(ctx context.Context) (string, error) {
	if m.bootID == "" {
		id, err := m.cfg.Net.AliasBoot(ctx)
		if err != nil {
			return "", err
		}
		m.bootID = id
	}
	return m.bootID, nil
}

func (m *Manager) ensureAlias(ctx context.Context, addr netip.Addr) error {
	id, err := m.boot(ctx)
	if err != nil {
		return err
	}
	created, err := m.cfg.Net.AddAlias(ctx, addr)
	if err != nil || !created {
		return err
	}
	if err = m.recordAlias(addr, id); err != nil {
		return errors.Join(err, m.cfg.Net.RemoveAlias(context.WithoutCancel(ctx), addr))
	}
	return nil
}

func (m *Manager) recordAlias(addr netip.Addr, boot string) error {
	return m.state.Update(func(s *State) {
		for i, e := range s.Entries {
			if e.Addr == addr.String() {
				s.Entries[i].AliasBoot = boot
				return
			}
		}
	})
}

func (m *Manager) releaseAliases(ctx context.Context, keep map[netip.Addr]bool) error {
	for _, e := range m.state.Snapshot().Entries {
		if e.AliasBoot == "" {
			continue
		}
		addr := netip.MustParseAddr(e.Addr)
		if keep[addr] {
			continue
		}
		id, err := m.boot(ctx)
		if err != nil {
			return err
		}
		// A previous boot's lo0 vanished. The same address may now belong to someone else.
		if id == e.AliasBoot {
			if err = m.cfg.Net.RemoveAlias(ctx, addr); err != nil {
				return err
			}
		}
		if err = m.recordAlias(addr, ""); err != nil {
			return err
		}
	}
	return nil
}
