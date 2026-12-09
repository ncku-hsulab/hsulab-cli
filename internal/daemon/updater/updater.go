// Package updater installs hsulabd releases. It does not verify signatures itself: it calls the
// CLI's update package, which checks the Sigstore signer identity of the release workflow and the
// archive checksum before replacing the binary (design rev. 4: every release is cosign-verified).
//
// Two paths reach Apply: a relay UPDATE command that names a version (the verified latest release
// must equal it, otherwise nothing is installed), and automatic updates. Automatic updates are
// installed when no SSH or forward session has been open for 10 minutes, and at the latest 24 h
// after the release was first seen. The release date is not in the update package, so the time
// the daemon first saw the tag is used as the release time.
package updater

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/update"
)

// Intervals fixed by the design (rev. 4).
const (
	IdleBeforeInstall = 10 * time.Minute
	MaxDelay          = 24 * time.Hour
)

// Errors reported to the relay as stable codes.
var (
	ErrVersionUnavailable = errors.New("update_version_unavailable")
	ErrAlreadyCurrent     = errors.New("update_already_current")
	ErrDevelopmentBuild   = errors.New("update_development_build")
	// ErrInProgress means another update (a relay UPDATE or the automatic one) is running.
	ErrInProgress = errors.New("update_in_progress")
)

// Updater installs one update at a time: ApplyVersion refuses with ErrInProgress while another runs, so a
// relay UPDATE and the automatic update never replace the binary concurrently.
type Updater struct {
	Current string
	HTTP    *http.Client
	// Check and Apply default to the CLI's update package. Tests replace them.
	Check func(ctx context.Context, client *http.Client, current string) (*update.Plan, error)
	Apply func(ctx context.Context, client *http.Client, plan *update.Plan) error
	Now   func() time.Time

	running atomic.Bool
}

// New returns an Updater for the running build.
func New(current string, client *http.Client) *Updater {
	return &Updater{
		Current: current,
		HTTP:    client,
		Check:   update.Check,
		Apply:   update.Apply,
		Now:     time.Now,
	}
}

// Result is what an update reports.
type Result struct {
	From, To string
}

// ApplyVersion installs version, which must be the current verified latest release.
func (u *Updater) ApplyVersion(ctx context.Context, version string) (Result, error) {
	if u.Current == "dev" || u.Current == "" {
		return Result{}, ErrDevelopmentBuild
	}
	if !u.running.CompareAndSwap(false, true) {
		return Result{}, ErrInProgress
	}
	defer u.running.Store(false)
	plan, err := u.Check(ctx, u.HTTP, u.Current)
	if err != nil {
		return Result{}, err
	}
	if plan.Latest != version {
		return Result{}, fmt.Errorf("%w: latest is %s, not %s", ErrVersionUnavailable, plan.Latest, version)
	}
	if !plan.Available {
		return Result{}, ErrAlreadyCurrent
	}
	if err := u.Apply(ctx, u.HTTP, plan); err != nil {
		// A failed verification leaves the binary as it was; the error is returned unchanged.
		return Result{}, err
	}
	return Result{From: plan.Current, To: plan.Latest}, nil
}

// Decision describes whether an automatic update should run now.
type Decision struct {
	Install bool
	Reason  string
}

// Due decides automatic installation for a release first seen at firstSeen.
//
//   - enabled false (per-machine opt-out): never.
//   - a session was open within the last 10 minutes: wait.
//   - otherwise: install once no session has been open for 10 minutes, or once 24 h have passed
//     since firstSeen, whichever comes first.
func Due(enabled bool, now, firstSeen, lastSessionEnd time.Time, sessionsOpen int) Decision {
	if !enabled {
		return Decision{Reason: "auto_update_disabled"}
	}
	if now.Sub(firstSeen) >= MaxDelay {
		return Decision{Install: true, Reason: "max_delay_reached"}
	}
	if sessionsOpen > 0 {
		return Decision{Reason: "session_open"}
	}
	if now.Sub(lastSessionEnd) >= IdleBeforeInstall {
		return Decision{Install: true, Reason: "idle"}
	}
	return Decision{Reason: "waiting_for_idle"}
}

// Available reports the latest release, if it is newer than the running build.
func (u *Updater) Available(ctx context.Context) (*update.Plan, error) {
	if u.Current == "dev" || u.Current == "" {
		return nil, ErrDevelopmentBuild
	}
	plan, err := u.Check(ctx, u.HTTP, u.Current)
	if err != nil {
		return nil, err
	}
	if !plan.Available {
		return nil, nil
	}
	return plan, nil
}
