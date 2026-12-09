// Package commands executes the relay's commands on this machine: RESTART, UPDATE and REMOVE
// (protocol section 8.6). Each returns a stable error code, never free text from the server.
package commands

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/updater"
)

// Kind of command, mirroring control.proto CommandKind.
type Kind string

const (
	KindRestart Kind = "RESTART"
	KindUpdate  Kind = "UPDATE"
	KindRemove  Kind = "REMOVE"
)

// Command is a relay command.
type Command struct {
	ID      string
	Kind    Kind
	Version string
}

// Result is what goes back as CommandResult.
type Result struct {
	ID        string
	OK        bool
	ErrorCode string
}

// Remover undoes what the daemon created. Accounts are never deleted here (design section 3:
// deleting accounts needs a signed instruction).
type Remover struct {
	Ledger    *service.Ledger
	Uninstall func(ctx context.Context) error
	StateDir  string
}

// Report lists what Remove did and what it deliberately kept.
type Report struct {
	Removed      []string `json:"removed"`
	KeptAccounts []string `json:"keptAccounts"`
}

// Run undoes every ledger entry and then removes the state directory. Entries that fail stay
// in the ledger so a later run can finish the job.
func (r Remover) Run(ctx context.Context) (Report, error) {
	var rep Report
	entries, err := r.Ledger.Entries()
	if err != nil {
		return rep, err
	}
	var problems []error
	// Unload the service first, so nothing restarts the daemon while its files go away.
	if r.Uninstall != nil && len(entries) > 0 {
		if err := r.Uninstall(ctx); err != nil {
			problems = append(problems, fmt.Errorf("remove service: %w", err))
		}
	}
	for _, e := range entries {
		switch e.Kind {
		case service.KindFile:
			if err := os.Remove(e.Path); err != nil && !os.IsNotExist(err) {
				problems = append(problems, fmt.Errorf("remove %s: %w", e.Path, err))
				continue
			}
			rep.Removed = append(rep.Removed, e.Path)
		case service.KindService:
			rep.Removed = append(rep.Removed, "service:"+e.Name)
		case service.KindAccount:
			rep.KeptAccounts = append(rep.KeptAccounts, e.Name)
			continue
		default:
			problems = append(problems, fmt.Errorf("no undo for %s entries yet", e.Kind))
			continue
		}
		if err := r.Ledger.Drop(e); err != nil {
			problems = append(problems, err)
		}
	}
	if len(problems) > 0 {
		return rep, errors.Join(problems...)
	}
	if err := os.RemoveAll(filepath.Clean(r.StateDir)); err != nil {
		return rep, err
	}
	rep.Removed = append(rep.Removed, r.StateDir)
	return rep, nil
}

// maxConcurrentCommands bounds the commands that run at once. The relay sends one at a time; more are
// refused with command_busy instead of piling up goroutines.
const maxConcurrentCommands = 4

// Dispatcher runs commands. Restart and Remove hooks are supplied by the daemon.
type Dispatcher struct {
	Updater *updater.Updater
	// Restart requests a clean exit so the service manager restarts the daemon.
	Restart func()
	Remover Remover
	// Shutdown is called after a successful REMOVE so the daemon stops reconnecting.
	Shutdown func()

	running atomic.Int32
}

// Handle executes one command and reports its result.
func (d *Dispatcher) Handle(ctx context.Context, c Command) Result {
	res := Result{ID: c.ID}
	if d.running.Add(1) > maxConcurrentCommands {
		d.running.Add(-1)
		res.ErrorCode = "command_busy"
		return res
	}
	defer d.running.Add(-1)
	switch c.Kind {
	case KindRestart:
		if d.Restart == nil {
			res.ErrorCode = "restart_unavailable"
			return res
		}
		d.Restart()
		res.OK = true
	case KindUpdate:
		if d.Updater == nil {
			res.ErrorCode = "update_unavailable"
			return res
		}
		if c.Version == "" {
			res.ErrorCode = "update_version_missing"
			return res
		}
		if _, err := d.Updater.ApplyVersion(ctx, c.Version); err != nil {
			res.ErrorCode = updateErrorCode(err)
			return res
		}
		res.OK = true
		if d.Restart != nil {
			d.Restart()
		}
	case KindRemove:
		if _, err := d.Remover.Run(ctx); err != nil {
			res.ErrorCode = "remove_failed"
			return res
		}
		res.OK = true
		if d.Shutdown != nil {
			d.Shutdown()
		}
	default:
		res.ErrorCode = "command_unknown"
	}
	return res
}

// updateErrorCode maps update failures to stable codes. Signature failures are reported as
// update_signature_invalid when the CLI's update package says so, and as update_failed otherwise.
func updateErrorCode(err error) string {
	switch {
	case errors.Is(err, updater.ErrVersionUnavailable):
		return "update_version_unavailable"
	case errors.Is(err, updater.ErrAlreadyCurrent):
		return "update_already_current"
	case errors.Is(err, updater.ErrDevelopmentBuild):
		return "update_development_build"
	case errors.Is(err, updater.ErrInProgress):
		return "update_in_progress"
	}
	return "update_failed"
}
