package machinecmd

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

// This file is the one place the handover command touches the Portal's CLI sign-ins (GET /api/v1/me/cli-sessions,
// POST …/{id}/revoke, PUT …/{id}/scope). It is kept apart so the handover flow does not depend on those calls: when
// they fail, the handover stays applied and the command only says what to do on the Portal.

// cliSession is one of the caller's CLI sign-ins, as the Portal lists it.
type cliSession struct {
	ID        string  `json:"id"`
	Scope     string  `json:"scope"`
	MachineID *string `json:"machineId"`
	Current   bool    `json:"current"`
}

// listCLISessions returns the caller's CLI sign-ins that are still usable.
func listCLISessions(ctx context.Context, f *cmdutil.Factory) ([]cliSession, error) {
	portal, err := f.Portal()
	if err != nil {
		return nil, err
	}
	var out struct {
		Items []cliSession `json:"items"`
	}
	if err := portal.Do(ctx, api.Request{Method: http.MethodGet, Path: "/api/v1/me/cli-sessions"}, &out); err != nil {
		return nil, err
	}
	return out.Items, nil
}

// revokeCLISession ends one CLI sign-in at once.
func revokeCLISession(ctx context.Context, f *cmdutil.Factory, id string) error {
	portal, err := f.Portal()
	if err != nil {
		return err
	}
	return portal.Do(ctx, api.Request{Method: http.MethodPost, Path: "/api/v1/me/cli-sessions/" + url.PathEscape(id) + "/revoke", Body: map[string]any{}}, nil)
}

// rescopeCLISession lowers one CLI sign-in to the connect scope (it cannot be raised again).
func rescopeCLISession(ctx context.Context, f *cmdutil.Factory, id string) error {
	portal, err := f.Portal()
	if err != nil {
		return err
	}
	return portal.Do(ctx, api.Request{Method: http.MethodPut, Path: "/api/v1/me/cli-sessions/" + url.PathEscape(id) + "/scope", Body: map[string]any{"scope": "connect"}}, nil)
}

// offerLocalSessions runs after a handover is applied. When this computer is the machine that was handed over
// (its hsulabd is enrolled with that machine ID) and the caller has CLI sign-ins from it, it asks what to do with them:
// sign them out, keep only the connect scope, or keep them. The default, and the answer without a terminal, keeps them.
func offerLocalSessions(ctx context.Context, f *cmdutil.Factory, machine connectapi.Id, name string) error {
	local, ok := LocalMachineID(ctx)
	if !ok || !strings.EqualFold(local, machine.String()) {
		return nil
	}
	sessions, err := listCLISessions(ctx, f)
	if err != nil {
		return err
	}
	var here []cliSession
	for _, s := range sessions {
		if s.MachineID != nil && strings.EqualFold(*s.MachineID, machine.String()) {
			here = append(here, s)
		}
	}
	if len(here) == 0 {
		return nil
	}
	const (
		choiceSignOut = iota
		choiceConnectOnly
		choiceKeep
	)
	choice, err := cmdutil.Select(ctx, f.IOStreams, msg.T("handover_local_question", name),
		[]string{msg.T("handover_local_sign_out"), msg.T("handover_local_connect_only"), msg.T("handover_local_keep")}, choiceKeep)
	if err != nil {
		return err
	}
	// The sign-in this command runs with is the current one: it goes last, so the other calls still have a token.
	slices.SortStableFunc(here, func(a, b cliSession) int { return boolRank(a.Current) - boolRank(b.Current) })
	for _, s := range here {
		switch choice {
		case choiceSignOut:
			if err := revokeCLISession(ctx, f, s.ID); err != nil {
				return err
			}
		case choiceConnectOnly:
			if strings.EqualFold(s.Scope, "connect") {
				continue
			}
			if err := rescopeCLISession(ctx, f, s.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}
