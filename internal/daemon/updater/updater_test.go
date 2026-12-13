package updater

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/update"
)

func fakeUpdater(latest string, available bool, applyErr error, applied *int) *Updater {
	return &Updater{
		Current: "v1.0.0",
		HTTP:    &http.Client{},
		Check: func(context.Context, *http.Client, string) (*update.Plan, error) {
			return &update.Plan{Current: "v1.0.0", Latest: latest, Available: available}, nil
		},
		Apply: func(context.Context, *http.Client, *update.Plan) error {
			*applied++
			return applyErr
		},
		Now: time.Now,
	}
}

func TestUpdateToOtherVersionRefused(t *testing.T) {
	applied := 0
	u := fakeUpdater("v1.2.0", true, nil, &applied)
	_, err := u.ApplyVersion(context.Background(), "v1.1.0")
	if !errors.Is(err, ErrVersionUnavailable) {
		t.Fatalf("err = %v, want ErrVersionUnavailable", err)
	}
	if applied != 0 {
		t.Fatal("a non-latest version was installed")
	}
}

func TestVerificationFailureLeavesBinaryAlone(t *testing.T) {
	applied := 0
	// update.Apply returns the signature error; the updater must return it and report nothing installed.
	sigErr := errors.New("signature does not verify")
	u := fakeUpdater("v1.2.0", true, sigErr, &applied)
	res, err := u.ApplyVersion(context.Background(), "v1.2.0")
	if !errors.Is(err, sigErr) {
		t.Fatalf("err = %v", err)
	}
	if res.To != "" || applied != 1 {
		t.Fatalf("res=%+v applied=%d", res, applied)
	}
}

func TestAlreadyCurrentAndDevBuild(t *testing.T) {
	applied := 0
	u := fakeUpdater("v1.0.0", false, nil, &applied)
	if _, err := u.ApplyVersion(context.Background(), "v1.0.0"); !errors.Is(err, ErrAlreadyCurrent) {
		t.Fatalf("err = %v", err)
	}
	dev := &Updater{Current: "dev", Check: u.Check, Apply: u.Apply}
	if _, err := dev.ApplyVersion(context.Background(), "v1.0.0"); !errors.Is(err, ErrDevelopmentBuild) {
		t.Fatalf("dev build err = %v", err)
	}
}

func TestDueRules(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		enabled  bool
		first    time.Time
		lastEnd  time.Time
		sessions int
		want     bool
	}{
		{"opted out never installs", false, now.Add(-30 * time.Hour), now.Add(-time.Hour), 0, false},
		{"idle for 10 min installs", true, now, now.Add(-10 * time.Minute), 0, true},
		{"recent session waits", true, now, now.Add(-9 * time.Minute), 0, false},
		{"open session waits", true, now, now.Add(-time.Hour), 1, false},
		{"24 h after release installs even with a session", true, now.Add(-24 * time.Hour), now, 1, true},
	}
	for _, c := range cases {
		got := Due(c.enabled, now, c.first, c.lastEnd, c.sessions)
		if got.Install != c.want {
			t.Errorf("%s: install=%v (%s), want %v", c.name, got.Install, got.Reason, c.want)
		}
	}
}

// One update at a time: a second ApplyVersion while the first installs is refused, and works again afterwards.
func TestConcurrentUpdateRefused(t *testing.T) {
	applied := 0
	u := fakeUpdater("v1.2.0", true, nil, &applied)
	started, release := make(chan struct{}), make(chan struct{})
	apply := u.Apply
	u.Apply = func(ctx context.Context, c *http.Client, p *update.Plan) error {
		close(started)
		<-release
		return apply(ctx, c, p)
	}
	done := make(chan error)
	go func() {
		_, err := u.ApplyVersion(context.Background(), "v1.2.0")
		done <- err
	}()
	<-started
	if _, err := u.ApplyVersion(context.Background(), "v1.2.0"); !errors.Is(err, ErrInProgress) {
		t.Fatalf("second update: err = %v, want ErrInProgress", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	u.Apply = apply
	if _, err := u.ApplyVersion(context.Background(), "v1.2.0"); err != nil || applied != 2 {
		t.Fatalf("update after the first ended: err=%v applied=%d", err, applied)
	}
}

func TestInstalledMacPreviewToStable(t *testing.T) {
	const current = "v0.1.34-dev.529447f"
	const stable = "v0.1.34"
	if update.Newer(current, "v0.1.33") {
		t.Fatal("older stable would downgrade preview")
	}
	applied := 0
	u := fakeUpdater(stable, true, nil, &applied)
	u.Current = current
	u.Check = func(_ context.Context, _ *http.Client, from string) (*update.Plan, error) {
		return &update.Plan{Current: from, Latest: stable, Available: update.Newer(from, stable)}, nil
	}
	plan, err := u.Available(t.Context())
	if err != nil || plan == nil || plan.Latest != stable {
		t.Fatalf("stable not offered: %v", err)
	}
	result, err := u.ApplyVersion(t.Context(), plan.Latest)
	if err != nil || result.From != current || result.To != stable || applied != 1 {
		t.Fatalf("unexpected transition: %+v %v", result, err)
	}
}
