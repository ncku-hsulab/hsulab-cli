package route

import (
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// accessFlags are the access settings shared by `service` and `route update`. They mirror the
// web form: who may open the route, from where, and per-path exceptions.
type accessFlags struct {
	members        []string
	access         string
	roles          []string
	allow          []string
	listed         bool
	directoryRoles []string
	category       string
	ingress        string
	rules          []string
	tokenHeader    string
	externals      bool
}

func (a *accessFlags) register(cmd *cobra.Command, defaults bool) {
	cmd.Flags().StringSliceVar(&a.members, "member-id", nil, "require sign-in and replace the member list with these user UUIDs, including the owner (repeatable)")

	flags := cmd.Flags()
	accessDefault, ingressDefault := "", ""
	if defaults {
		accessDefault, ingressDefault = "sso", "wan"
	}
	flags.StringVar(&a.access, "access", accessDefault, "存取保護, who may open it: public (免登入), sso (單一登入: any HsuLab account), roles (單一登入, --role required) or external (外部人員 only)")
	flags.BoolVar(&a.externals, "externals", false, "also let 外部人員 (external people) sign in (by email; manage them with hsulab route externals and hsulab route guests)")
	flags.StringSliceVar(&a.roles, "role", nil, "role allowed when --access roles (repeatable)")
	cmd.MarkFlagsMutuallyExclusive("access", "member-id")
	cmd.MarkFlagsMutuallyExclusive("role", "member-id")
	flags.StringSliceVar(&a.allow, "allow", nil, "source IP or CIDR allowed to connect (repeatable; default anywhere)")
	flags.BoolVar(&a.listed, "listed", false, "顯示在應用目錄: show it in the app directory")
	flags.StringSliceVar(&a.directoryRoles, "directory-role", nil, "roles that see it in the app directory (with --listed)")
	flags.StringVar(&a.category, "category", "", "類別: the app directory category")
	flags.StringVar(&a.ingress, "ingress", ingressDefault, "where the URL works: wan (public internet, *.apps.hsulab.net) or internal (lab network or VPN only, *.int.hsulab.net)")
	flags.StringArrayVar(&a.rules, "rule", nil, "path rule PREFIX[:METHODS]=MODE[@members|@externals], MODE is public, sso, sso-or-token or token (repeatable)")
	flags.StringVar(&a.tokenHeader, "token-header", "", "header that carries access tokens for token rules (default Authorization)")
	_ = cmd.RegisterFlagCompletionFunc("access", cobra.FixedCompletions([]string{"public", "sso", "roles", "external"}, cobra.ShellCompDirectiveNoFileComp))
	_ = cmd.RegisterFlagCompletionFunc("ingress", cobra.FixedCompletions([]string{"internal", "wan"}, cobra.ShellCompDirectiveNoFileComp))
}

// accessExternal is --access external: only external people, no members.
const accessExternal portal.AppRouteInputAccess = "EXTERNAL"

func parseAccess(value string) (portal.AppRouteInputAccess, error) {
	switch strings.ToLower(value) {
	case "public":
		return portal.AppRouteInputAccessPUBLIC, nil
	case "sso":
		return portal.AppRouteInputAccessSSO, nil
	case "roles", "sso-roles", "sso_roles":
		return portal.AppRouteInputAccessSSOROLES, nil
	case "external", "externals":
		return accessExternal, nil
	}
	return "", clierr.UsageError("%s", msg.T("bad_access", value))
}

// withAccess is base with --access applied: who may open the route (Gateway v2 access policy).
func withAccess(base portal.AppRouteAccessPolicy, access portal.AppRouteInputAccess) portal.AppRouteAccessPolicy {
	policy := base
	policy.Members.UserIds = nil
	policy.Mode = portal.AppRouteAccessPolicyModeSIGNIN
	policy.Members.Enabled, policy.Members.RolesOnly = true, false
	switch access {
	case portal.AppRouteInputAccessPUBLIC:
		policy.Mode = portal.AppRouteAccessPolicyModePUBLIC
	case portal.AppRouteInputAccessSSOROLES:
		policy.Members.RolesOnly = true
	case accessExternal:
		policy.Members.Enabled = false
		policy.Externals.Enabled = true
	}
	return policy
}

// policyOf is the access policy a new route gets from --access and --externals.
func policyOf(access portal.AppRouteInputAccess, externals bool) portal.AppRouteAccessPolicy {
	policy := withAccess(portal.AppRouteAccessPolicy{}, access)
	if externals {
		policy.Externals.Enabled = true
	}
	return policy
}

func parseIngress(value string) (portal.AppRouteInputIngress, error) {
	switch strings.ToLower(value) {
	case "internal":
		return portal.AppRouteInputIngressINTERNAL, nil
	case "wan":
		return portal.AppRouteInputIngressWAN, nil
	}
	return "", clierr.UsageError("%s", msg.T("bad_ingress", value))
}

// parseRules turns "PREFIX[:METHODS]=MODE" flags into rules.
func parseRules(values []string) ([]portal.AppRouteRule, error) {
	rules := make([]portal.AppRouteRule, 0, len(values))
	for _, value := range values {
		target, mode, ok := strings.Cut(value, "=")
		if !ok {
			return nil, clierr.UsageError("%s", msg.T("bad_rule", value))
		}
		prefix, methodList, _ := strings.Cut(target, ":")
		if !strings.HasPrefix(prefix, "/") {
			return nil, clierr.UsageError("%s", msg.T("bad_rule_prefix", value))
		}
		rule := portal.AppRouteRule{Prefix: prefix, Methods: []portal.AppRouteRuleMethods{}}
		mode, audience, _ := strings.Cut(mode, "@")
		switch strings.ToLower(audience) {
		case "":
		case "members", "member":
			members := portal.AppRouteRuleAudienceMEMBERS
			rule.Audience = &members
		case "externals", "external":
			externals := portal.AppRouteRuleAudienceEXTERNALS
			rule.Audience = &externals
		default:
			return nil, clierr.UsageError("%s", msg.T("bad_rule_audience", value))
		}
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
			return nil, clierr.UsageError("%s", msg.T("bad_rule_mode", value))
		}
		if methodList != "" {
			for _, method := range strings.Split(methodList, ",") {
				m := portal.AppRouteRuleMethods(strings.ToUpper(strings.TrimSpace(method)))
				if !slices.Contains(knownMethods, m) {
					return nil, clierr.UsageError("%s", msg.T("bad_rule_method", value, method))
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

func (a *accessFlags) memberIDs() ([]uuid.UUID, error) {
	if len(a.members) == 0 {
		return nil, clierr.UsageError("--member-id needs at least one user UUID")
	}
	ids := make([]uuid.UUID, 0, len(a.members))
	for _, value := range a.members {
		id, err := uuid.Parse(value)
		if err != nil {
			return nil, clierr.UsageError("%s", msg.T("invalid_member_id", value))
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// apply copies set flags into a route input.
func (a *accessFlags) apply(input *portal.AppRouteInput) error {
	access, err := parseAccess(a.access)
	if err != nil {
		return err
	}
	if access == portal.AppRouteInputAccessSSOROLES && len(a.roles) == 0 {
		return clierr.UsageError("%s", msg.T("roles_need_role"))
	}
	if access != portal.AppRouteInputAccessSSOROLES && len(a.roles) > 0 {
		return clierr.UsageError("%s", msg.T("role_needs_roles"))
	}
	switch {
	case a.members != nil:
		ids, err := a.memberIDs()
		if err != nil {
			return err
		}
		policy := policyOf(portal.AppRouteInputAccessSSOROLES, a.externals)
		policy.Members.UserIds = &ids
		input.AccessPolicy = &policy
	case access == accessExternal || a.externals:
		policy := policyOf(access, a.externals)
		input.AccessPolicy = &policy
	default:
		input.Access = &access
	}
	ingress, err := parseIngress(a.ingress)
	if err != nil {
		return err
	}
	rules, err := parseRules(a.rules)
	if err != nil {
		return err
	}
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

// patch collects only the flags the user changed, for `route update`. Who may open the route is
// sent as the whole access policy, the current one with --access and --externals applied.
func (a *accessFlags) patch(cmd *cobra.Command, current portal.AppRouteAccessPolicy, patch map[string]any) error {
	changed := cmd.Flags().Changed
	if changed("access") || changed("externals") || changed("member-id") {
		policy := current
		if changed("access") {
			access, err := parseAccess(a.access)
			if err != nil {
				return err
			}
			if access == accessExternal && changed("externals") && !a.externals {
				return clierr.UsageError("%s", msg.T("external_needs_externals"))
			}
			policy = withAccess(current, access)
		}
		if changed("member-id") {
			ids, err := a.memberIDs()
			if err != nil {
				return err
			}
			policy = withAccess(current, portal.AppRouteInputAccessSSOROLES)
			policy.Members.UserIds = &ids
			patch["accessRoles"] = []string{}
		}
		if changed("externals") {
			if !a.externals && !policy.Members.Enabled {
				return clierr.UsageError("%s", msg.T("externals_only_route"))
			}
			policy.Externals.Enabled = a.externals
		}
		patch["accessPolicy"] = policy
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

// describeAccess is the route's 存取保護: 免登入, 單一登入 (optionally limited to roles) and/or 外部人員.
func describeAccess(r portal.AppRoute) string {
	p := r.AccessPolicy
	if p.Mode == portal.AppRouteAccessPolicyModePUBLIC {
		return msg.T("access_public")
	}
	var parts []string
	if p.Members.Enabled {
		switch {
		case p.Members.UserIds != nil:
			parts = append(parts, msg.T("access_members", len(*p.Members.UserIds)))
		case p.Members.RolesOnly:
			parts = append(parts, msg.T("access_roles", strings.Join(r.AccessRoles, ",")))
		default:
			parts = append(parts, msg.T("access_any_account"))
		}
	}
	if p.Externals.Enabled {
		parts = append(parts, msg.T("access_externals"))
	}
	return strings.Join(parts, " + ")
}

// routeURL is the route's https address, or "" when it has no host (an INFRA route without a
// domain comes back with an empty host, or null, which decodes to "").
func routeURL(r portal.AppRoute) string {
	if r.Hostname == "" {
		return ""
	}
	return "https://" + r.Hostname
}

// orDash is the table text for a value the Portal may leave empty.
func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
