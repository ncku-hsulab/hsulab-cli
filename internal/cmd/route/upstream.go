package route

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

// A 直接連線 upstream host is an IP address or an in-cluster Service name, <svc>.<ns>.svc or
// <svc>.<ns>.svc.cluster.local (any case, at most 253 characters). The Portal stores the full form
// and resolves it; it decides what the name may point at.
var serviceName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\.svc(\.cluster\.local)?$`)

// isServiceName reports whether host is an in-cluster Service name.
func isServiceName(host string) bool {
	return len(host) <= 253 && serviceName.MatchString(strings.ToLower(host))
}

// parseUpstream splits HOST:PORT where HOST is an IP address or a Service name. flag names the
// flag or argument in messages.
func parseUpstream(value, flag string) (string, int, error) {
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return "", 0, clierr.UsageError("%s", msg.T("upstream_host_port", flag))
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, clierr.UsageError("%s", msg.T("upstream_port_range", flag))
	}
	if _, err := netip.ParseAddr(host); err != nil && !isServiceName(host) {
		return "", 0, &clierr.Error{Exit: clierr.ExitUsage, Code: "usage", Message: msg.T("upstream_not_host", host), Hint: msg.T("hint_upstream_forms")}
	}
	return host, port, nil
}

// explainUpstreamError adds what to do for the Portal's upstream errors about host.
func explainUpstreamError(err error, host string) error {
	switch {
	case err == nil:
		return nil
	case api.IsCode(err, "not_ip"):
		e := clierr.AsError(err)
		e.Hint = msg.T("hint_upstream_forms")
		return e
	case api.IsCode(err, "service_not_found"):
		e := clierr.AsError(err)
		e.Message = msg.T("cluster_service_not_found", host)
		e.Hint = msg.T("hint_cluster_service_not_found")
		return e
	case api.IsCode(err, "blocked_target"):
		e := clierr.AsError(err)
		if isServiceName(host) {
			e.Hint = msg.T("hint_blocked_service")
		}
		return e
	}
	return err
}

// warnNotServed says so when the Portal saved the route but leaves it out of the gateway, such as a
// Service name that does not resolve yet.
func warnNotServed(ctx context.Context, f *cmdutil.Factory, svc service, routeID, host string) {
	overview, err := svc.overview(ctx)
	if err != nil {
		return
	}
	for _, n := range overview.Sync.NotServed {
		if n.RouteId.String() != routeID {
			continue
		}
		if n.Code == "service_not_found" {
			cmdutil.Status(f.IOStreams, "%s", msg.T("warn_service_not_found", host))
		} else {
			cmdutil.Status(f.IOStreams, "%s", msg.T("warn_not_served", n.Code))
		}
		return
	}
}
