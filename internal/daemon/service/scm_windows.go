//go:build windows

package service

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// scmBackend installs hsulabd as a Windows service running as LocalSystem. The service's own
// process starts with `hsulab daemon run` and reports to the SCM through svc.Run (see
// runner_windows.go).
type scmBackend struct{ layout Layout }

func newSCMBackend(l Layout) Backend { return &scmBackend{layout: l} }

func (b *scmBackend) Install(_ context.Context, s Spec) ([]LedgerEntry, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("connect to the service manager (run as Administrator): %w", err)
	}
	defer func() { _ = m.Disconnect() }()
	if existing, err := m.OpenService(WindowsName); err == nil {
		_ = existing.Close()
		return nil, fmt.Errorf("service %s already exists; run `hsulab daemon uninstall` first", WindowsName)
	}
	service, err := m.CreateService(WindowsName, s.Exe, mgr.Config{
		DisplayName: "HsuLab daemon",
		Description: s.Description,
		StartType:   mgr.StartAutomatic,
	}, s.Args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = service.Close() }()
	entries := []LedgerEntry{{Kind: KindService, Name: WindowsName}}
	if err := service.Start(); err != nil {
		return entries, fmt.Errorf("start %s: %w", WindowsName, err)
	}
	return entries, nil
}

func (b *scmBackend) Uninstall(context.Context) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	service, err := m.OpenService(WindowsName)
	if err != nil {
		return nil // already gone
	}
	defer func() { _ = service.Close() }()
	_, _ = service.Control(svc.Stop)
	// Stop is asynchronous. Until the process has exited its binary stays locked, and removing
	// it would fail with "Access is denied".
	waitStopped(service, 30*time.Second)
	return service.Delete()
}

// waitStopped polls until the service reports Stopped or timeout passes.
func waitStopped(s *mgr.Service, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		status, err := s.Query()
		if err != nil || status.State == svc.Stopped {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// Reconcile does nothing: the SCM entry has no content that changes between releases.
func (b *scmBackend) Reconcile(context.Context, Spec) (bool, error) { return false, nil }

func (b *scmBackend) Start(context.Context) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	service, err := m.OpenService(WindowsName)
	if err != nil {
		return err
	}
	defer func() { _ = service.Close() }()
	return service.Start()
}

func (b *scmBackend) Stop(context.Context) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	service, err := m.OpenService(WindowsName)
	if err != nil {
		return err
	}
	defer func() { _ = service.Close() }()
	if _, err = service.Control(svc.Stop); err != nil {
		return err
	}
	waitStopped(service, 30*time.Second)
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Stopped {
		return fmt.Errorf("%s did not stop", WindowsName)
	}
	return nil
}
