package route

import (
	"errors"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// routeSuffix is the domain under which routes of ingress live ("" when the Portal has none).
// It mirrors the overview the Portal sends: WAN routes use suffix, internal routes
// internalSuffix (which equals suffix when no separate one is configured).
func routeSuffix(o *portal.AppRoutesOverview, ingress string) string {
	if o == nil {
		return ""
	}
	if strings.EqualFold(ingress, string(portal.AppRouteIngressINTERNAL)) && o.InternalSuffix != nil && *o.InternalSuffix != "" {
		return *o.InternalSuffix
	}
	if o.Suffix != nil {
		return *o.Suffix
	}
	return ""
}

// routeParent is the name a route's label sits under: its suffix for a lab app, the
// infrastructure suffix, or <namespace>.<suffix> for a person's own service. namespace is the
// route's own ("" for a new route: the caller's, from the overview).
func routeParent(o *portal.AppRoutesOverview, ingress, zone, namespace string) string {
	if o == nil {
		return ""
	}
	switch strings.ToUpper(zone) {
	case "INFRA":
		if o.InfraSuffix != nil && *o.InfraSuffix != "" {
			return *o.InfraSuffix
		}
		return routeSuffix(o, "WAN")
	case "MEMBER":
		suffix := routeSuffix(o, ingress)
		if namespace == "" {
			namespace = o.Namespace
		}
		if namespace == "" || suffix == "" {
			return suffix
		}
		return namespace + "." + suffix
	}
	return routeSuffix(o, ingress)
}

// zoneText is a route's zone (歸屬) for tables: lab, infra, or member with whose service it is.
func zoneText(r portal.AppRoute) string {
	zone := strings.ToLower(string(r.Zone))
	if r.Zone == portal.AppRouteZoneMEMBER && r.Namespace != "" {
		return zone + " (" + r.Namespace + ")"
	}
	return zone
}

// parseZone reads --zone: member (one's own service, the default), lab or infra
// (administrators only).
func parseZone(value string) (portal.AppRouteInputZone, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "member":
		return portal.AppRouteInputZoneMEMBER, nil
	case "lab":
		return portal.AppRouteInputZoneLAB, nil
	case "infra":
		return portal.AppRouteInputZoneINFRA, nil
	}
	return "", clierr.UsageError("%s", msg.T("zone_invalid", value))
}

// labelFromSubdomain reads --subdomain. A bare name is returned lowercased for the Portal to
// check. A full hostname is accepted when it is directly under suffix, so a pasted URL host
// works; any other domain is refused here, before a request, with the domain routes can use.
func labelFromSubdomain(value, suffix string) (string, error) {
	v := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if strings.Contains(v, "://") || strings.Contains(v, "/") {
		return "", subdomainError(msg.T("subdomain_url", value), suffix)
	}
	if !strings.Contains(v, ".") {
		return v, nil
	}
	if suffix == "" {
		return "", subdomainError(msg.T("subdomain_no_suffix", v), suffix)
	}
	suffix = strings.ToLower(suffix)
	label, ok := strings.CutSuffix(v, "."+suffix)
	if !ok {
		return "", subdomainError(msg.T("subdomain_other", v, suffix), suffix)
	}
	if strings.Contains(label, ".") {
		return "", subdomainError(msg.T("subdomain_nested", v, suffix), suffix)
	}
	return label, nil
}

func subdomainError(message, suffix string) error {
	hint := msg.T("hint_subdomain_plain")
	if suffix != "" {
		hint = msg.T("hint_subdomain", suffix)
	}
	return &clierr.Error{Exit: clierr.ExitUsage, Code: "invalid_hostname", Message: message, Hint: hint}
}

// withHostnameHint adds what to do to the Portal's refusals of a hostname.
func withHostnameHint(err error, suffix string) error {
	var e *clierr.Error
	if !errors.As(err, &e) || e.Hint != "" {
		return err
	}
	switch e.Code {
	case "invalid_hostname":
		e.Hint = msg.T("hint_label_rule_plain")
		if suffix != "" {
			e.Hint = msg.T("hint_label_rule", suffix)
		}
	case "reserved_hostname", "hostname_exists":
		e.Hint = msg.T("hint_other_name")
	case "zone_admin_only":
		e.Hint = msg.T("hint_zone_admin_only")
	case "zone_unavailable":
		e.Hint = msg.T("hint_zone_unavailable")
	case "zone_needs_owner":
		e.Hint = msg.T("hint_zone_needs_owner")
	case "infra_needs_sign_in":
		e.Hint = msg.T("hint_infra_needs_sign_in")
	}
	return err
}
