package route

import (
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// accessFlags are the access settings shared by `expose` and `route update`. They mirror the
// web form: who may open the route, from where, and per-path exceptions.
type accessFlags struct {
	access         string
	roles          []string
	allow          []string
	listed         bool
	directoryRoles []string
	category       string
	ingress        string
	rules          []string
	tokenHeader    string
}

func (a *accessFlags) register(cmd *cobra.Command, defaults bool) {
	flags := cmd.Flags()
	accessDefault, ingressDefault := "", ""
	if defaults {
		accessDefault, ingressDefault = "sso", "wan"
	}
	flags.StringVar(&a.access, "access", accessDefault, "who may open it: public, sso (any signed-in account) or roles (--role required)")
	flags.StringSliceVar(&a.roles, "role", nil, "role allowed when --access roles (repeatable)")
	flags.StringSliceVar(&a.allow, "allow", nil, "source IP or CIDR allowed to connect (repeatable; default anywhere)")
	flags.BoolVar(&a.listed, "listed", false, "show it in the Portal's app directory")
	flags.StringSliceVar(&a.directoryRoles, "directory-role", nil, "roles that see it in the directory (with --listed)")
	flags.StringVar(&a.category, "category", "", "directory category")
	flags.StringVar(&a.ingress, "ingress", ingressDefault, "where the URL works: wan (public internet, *.apps.hsulab.net) or internal (lab network or VPN only, *.int.hsulab.net)")
	flags.StringArrayVar(&a.rules, "rule", nil, "path rule PREFIX[:METHODS]=MODE, MODE is public, sso, sso-or-token or token (repeatable)")
	flags.StringVar(&a.tokenHeader, "token-header", "", "header that carries access tokens for token rules (default Authorization)")
	_ = cmd.RegisterFlagCompletionFunc("access", cobra.FixedCompletions([]string{"public", "sso", "roles"}, cobra.ShellCompDirectiveNoFileComp))
	_ = cmd.RegisterFlagCompletionFunc("ingress", cobra.FixedCompletions([]string{"internal", "wan"}, cobra.ShellCompDirectiveNoFileComp))
}

func parseAccess(value string) (portal.AppRouteInputAccess, error) {
	switch strings.ToLower(value) {
	case "public":
		return portal.AppRouteInputAccessPUBLIC, nil
	case "sso":
		return portal.AppRouteInputAccessSSO, nil
	case "roles", "sso-roles", "sso_roles":
		return portal.AppRouteInputAccessSSOROLES, nil
	}
	return "", clierr.UsageError("--access must be public, sso or roles, not %q", value)
}

func parseIngress(value string) (portal.AppRouteInputIngress, error) {
	switch strings.ToLower(value) {
	case "internal":
		return portal.AppRouteInputIngressINTERNAL, nil
	case "wan":
		return portal.AppRouteInputIngressWAN, nil
	}
	return "", clierr.UsageError("--ingress must be internal or wan, not %q", value)
}

// parseRules turns "PREFIX[:METHODS]=MODE" flags into rules.
func parseRules(values []string) ([]portal.AppRouteRule, error) {
	rules := make([]portal.AppRouteRule, 0, len(values))
	for _, value := range values {
		target, mode, ok := strings.Cut(value, "=")
		if !ok {
			return nil, clierr.UsageError("--rule %q must be PREFIX[:METHODS]=MODE", value)
		}
		prefix, methodList, _ := strings.Cut(target, ":")
		if !strings.HasPrefix(prefix, "/") {
			return nil, clierr.UsageError("--rule %q: the prefix must start with /", value)
		}
		rule := portal.AppRouteRule{Prefix: prefix, Methods: []portal.AppRouteRuleMethods{}}
		switch strings.ToLower(strings.ReplaceAll(mode, "_", "-")) {
		case "public":
			rule.Mode = portal.AppRouteRuleModePUBLIC
		case "sso":
			rule.Mode = portal.AppRouteRuleModeSSO
		case "sso-or-token":
			rule.Mode = portal.AppRouteRuleModeSSOORTOKEN
		case "token":
			rule.Mode = portal.AppRouteRuleModeTOKEN
		default:
			return nil, clierr.UsageError("--rule %q: MODE must be public, sso, sso-or-token or token", value)
		}
		if methodList != "" {
			for _, method := range strings.Split(methodList, ",") {
				m := portal.AppRouteRuleMethods(strings.ToUpper(strings.TrimSpace(method)))
				if !slices.Contains(knownMethods, m) {
					return nil, clierr.UsageError("--rule %q: unknown method %q", value, method)
				}
				rule.Methods = append(rule.Methods, m)
			}
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

var knownMethods = []portal.AppRouteRuleMethods{
	portal.AppRouteRuleMethodsGET, portal.AppRouteRuleMethodsHEAD, portal.AppRouteRuleMethodsPOST,
	portal.AppRouteRuleMethodsPUT, portal.AppRouteRuleMethodsPATCH, portal.AppRouteRuleMethodsDELETE,
	portal.AppRouteRuleMethodsOPTIONS,
}

// apply copies set flags into a route input.
func (a *accessFlags) apply(input *portal.AppRouteInput) error {
	access, err := parseAccess(a.access)
	if err != nil {
		return err
	}
	if access == portal.AppRouteInputAccessSSOROLES && len(a.roles) == 0 {
		return clierr.UsageError("--access roles needs at least one --role")
	}
	if access != portal.AppRouteInputAccessSSOROLES && len(a.roles) > 0 {
		return clierr.UsageError("--role only applies with --access roles")
	}
	ingress, err := parseIngress(a.ingress)
	if err != nil {
		return err
	}
	rules, err := parseRules(a.rules)
	if err != nil {
		return err
	}
	input.Access = access
	input.AccessRoles = nonNil(a.roles)
	input.SourceAllowlist = nonNil(a.allow)
	input.Listed = a.listed
	input.DirectoryRoles = nonNil(a.directoryRoles)
	input.Ingress = &ingress
	input.Rules = &rules
	if a.category != "" {
		input.Category = &a.category
	}
	if a.tokenHeader != "" {
		input.TokenHeader = &a.tokenHeader
	}
	return nil
}

// patch collects only the flags the user changed, for `route update`.
func (a *accessFlags) patch(cmd *cobra.Command, patch map[string]any) error {
	changed := cmd.Flags().Changed
	if changed("access") {
		access, err := parseAccess(a.access)
		if err != nil {
			return err
		}
		patch["access"] = access
	}
	if changed("role") {
		patch["accessRoles"] = nonNil(a.roles)
	}
	if changed("allow") {
		patch["sourceAllowlist"] = nonNil(a.allow)
	}
	if changed("listed") {
		patch["listed"] = a.listed
	}
	if changed("directory-role") {
		patch["directoryRoles"] = nonNil(a.directoryRoles)
	}
	if changed("category") {
		patch["category"] = a.category
	}
	if changed("ingress") {
		ingress, err := parseIngress(a.ingress)
		if err != nil {
			return err
		}
		patch["ingress"] = ingress
	}
	if changed("rule") {
		rules, err := parseRules(a.rules)
		if err != nil {
			return err
		}
		patch["rules"] = rules
	}
	if changed("token-header") {
		if a.tokenHeader == "" {
			patch["tokenHeader"] = nil
		} else {
			patch["tokenHeader"] = a.tokenHeader
		}
	}
	return nil
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func describeAccess(r portal.AppRoute) string {
	switch r.Access {
	case "PUBLIC":
		return "public"
	case "SSO":
		return "any account"
	default:
		return "roles: " + strings.Join(r.AccessRoles, ",")
	}
}

func routeURL(r portal.AppRoute) string { return "https://" + r.Hostname }
