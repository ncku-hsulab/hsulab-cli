package daemoncmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/forward"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sshd"
)

// sshStreams is the stream hook the daemon runs: the forward manager, plus the Portal-certificate
// mode reconciled whenever the policy, revocations, reductions or the directory change (Recheck runs after each).
// Recheck runs on the relay control loop, so the reconcile (CA fetch, sshd -t, reload) runs in the
// background. Requests that arrive while a reconcile runs are not dropped: the reconcile runs again afterwards,
// so the principals index always reflects the newest policy and directory state.
type sshStreams struct {
	*forward.Manager
	reconcile func()
	gate      *reconcileGate
}

func newSSHStreams(m *forward.Manager, reconcile func()) sshStreams {
	return sshStreams{Manager: m, reconcile: reconcile, gate: &reconcileGate{}}
}

// Recheck implements core.Streams.
func (s sshStreams) Recheck() {
	s.Manager.Recheck()
	s.gate.request(s.reconcile)
}

// reconcileGate runs one reconcile at a time in the background. A request made while one runs marks it pending, and
// the runner goes round again once the current run ends; it never runs two reconciles at once.
type reconcileGate struct {
	mu      sync.Mutex
	running bool
	pending bool
}

// request starts run in the background, or marks a pending run when one is already running.
func (g *reconcileGate) request(run func()) {
	g.mu.Lock()
	if g.running {
		g.pending = true
		g.mu.Unlock()
		return
	}
	g.running = true
	g.mu.Unlock()
	go func() {
		for {
			run()
			g.mu.Lock()
			if !g.pending {
				g.running = false
				g.mu.Unlock()
				return
			}
			g.pending = false
			g.mu.Unlock()
		}
	}()
}

var _ core.Streams = sshStreams{}

// sshModeFor builds the Portal-certificate mode with the production CA source and ledger.
func sshModeFor(h Host, store sshd.Policy, layoutLedger *service.Ledger, log *slog.Logger, tunnels *sshd.TunnelTable) *sshd.Mode {
	return sshd.NewMode(sshd.Options{
		Paths:   sshd.Paths{Root: h.Root},
		GOOS:    h.GOOS,
		Policy:  store,
		Ledger:  layoutLedger,
		Runner:  sshd.ExecRunner{},
		FetchCA: fetchCA,
		Tunnels: tunnels,
		Log:     log,
	})
}

// fetchCA downloads the Portal-certificate CA public key. The endpoint is public: the trust in the
// CA is bounded by the principals check, which needs a grant in the signed policy.
func fetchCA(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, connectapi.ServerURL()+"/ssh/ca.pub", nil)
	if err != nil {
		return nil, err
	}
	res, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 16<<10))
	if err != nil {
		return nil, err
	}
	line := strings.TrimSpace(string(body))
	if !strings.HasPrefix(line, "ssh-") && !strings.HasPrefix(line, "ecdsa-") {
		return nil, errors.New("not an OpenSSH public key")
	}
	return []byte(line + "\n"), nil
}

// hostKeysFor reports the host keys signed by the machine key. It runs once per relay session.
func hostKeysFor(paths sshd.Paths, settings *core.SettingsStore, ident *keys.Identity) func(context.Context) (*controlv1.HostKeys, error) {
	return func(context.Context) (*controlv1.HostKeys, error) {
		machineID := settings.Get().MachineID
		if machineID == "" {
			return nil, errors.New("machine not enrolled")
		}
		pinned, err := ident.PinnedKey()
		if err != nil {
			return nil, err
		}
		return sshd.HostKeyReport(paths, machineID, pinned, ident.Ed25519Private, time.Now())
	}
}
