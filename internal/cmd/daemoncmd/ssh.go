package daemoncmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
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
// mode reconciled whenever the policy, revocations or reductions change (Recheck runs after each).
// Recheck runs on the relay control loop, so the reconcile (CA fetch, sshd -t, reload) runs in the
// background, one at a time; a change that arrives meanwhile is picked up by the next Recheck.
type sshStreams struct {
	*forward.Manager
	reconcile func()
	busy      *atomic.Bool
}

func newSSHStreams(m *forward.Manager, reconcile func()) sshStreams {
	return sshStreams{Manager: m, reconcile: reconcile, busy: &atomic.Bool{}}
}

// Recheck implements core.Streams.
func (s sshStreams) Recheck() {
	s.Manager.Recheck()
	if s.busy.CompareAndSwap(false, true) {
		go func() {
			defer s.busy.Store(false)
			s.reconcile()
		}()
	}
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
