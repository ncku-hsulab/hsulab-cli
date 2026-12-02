//go:build windows

package daemoncmd

import (
	"context"

	"golang.org/x/sys/windows/svc"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
)

// serviceMain runs fn under the Service Control Manager when started as a service, and in the
// foreground otherwise. A Stop request from the SCM cancels the context.
func serviceMain(parent context.Context, fn func(ctx context.Context) error) error {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !isService {
		return fn(parent)
	}
	return svc.Run(service.WindowsName, &scmHandler{run: fn, parent: parent})
}

type scmHandler struct {
	run    func(ctx context.Context) error
	parent context.Context
}

func (h *scmHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(h.parent)
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- h.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case req := <-requests:
			switch req.Cmd {
			case svc.Interrogate:
				status <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				err := <-errc // the run ends after cancel; its error is the cancellation
				_ = err
				return false, 0
			}
		case err := <-errc:
			_ = err
			// A restart or removal ends the run; the SCM restarts the service on failure.
			return false, 1
		}
	}
}
