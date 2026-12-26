package application

import (
	"context"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/route"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

type createOptions struct {
	kind, appType, slug, name, description, url, protocol string
	// SSO settings given at creation.
	redirects, postLogout, scopes []string
	authMethod, signing           string
	noPKCE, freshStrongAuth       bool
	metadata, nameID              string
	encrypted                     bool
	hosted                        *route.Hosted
}

func newCreateCmd(f *cmdutil.Factory) *cobra.Command {
	opts := &createOptions{}
	cmd := &cobra.Command{
		Use:   "create --kind bookmark|sso|hosted",
		Short: "Create a bookmark, a single sign-on app or a self-hosted service",
		Long: `Create an application of one of the Portal's three kinds:

  bookmark   書籤: a link in the app directory; it does not protect its destination.
               --url
  sso        單一登入應用: a service that signs people in with HsuLab over OIDC or SAML.
               --protocol oidc|saml --url, and optionally its settings now:
               OIDC --redirect-uri …, SAML --metadata @sp.xml (needs a recent sign-in);
               or later with ` + "`hsulab app sso set-oidc|set-saml`" + `.
               Create a client secret with ` + "`hsulab app sso secret`" + ` (shown once).
  hosted     自架服務: 用 名稱.apps.hsulab.net 開放你架的服務 (served by a route).
               直接連線:       --via direct  --upstream IP:PORT [--protocol http|https --insecure]
               HsuLab Connect: --via connect --machine NAME --service NAME
                               [--connect-mode auto (自動) | direct (直連) | relay (經中繼)]
               存取保護 --access public (免登入) | sso | roles (單一登入) | external (外部人員),
               plus --role, --rule, --allow, --externals; where: --ingress, --subdomain
               (the subdomain defaults to --slug).
               The app's slug becomes route-<subdomain>; the route also answers to --slug.

--role is who may use it (sso: who may sign in; bookmark: who sees it; hosted: with
--access roles). 顯示在應用目錄 (--listed), 類別 (--category) and --directory-role place it in
the app directory; 位置 is set with hsulab app order.

Whatever you create is yours, administrators included: a hosted app is your own service by
default (--zone member, under your personal prefix) and a bookmark or SSO app is owned by you.
Administrators choose --zone lab or infra for the lab's apps and can hand any app to a person or
the admin role (管理員) afterwards with ` + "`hsulab app owner set`" + `.

A new application may start disabled (an SSO app always does: every sign-in fails until it is
enabled). The result shows its status and, while disabled, the next step: for an SSO app
without settings ` + "`hsulab app sso set-oidc|set-saml … --enable`" + `, otherwise
` + "`hsulab app enable`" + `. JSON output carries ` + "`enabled`" + ` and ` + "`next`" + `.`,
		Example: `  hsulab app create --kind bookmark --slug wiki --name Wiki --url https://wiki.example.org --role member
  hsulab app create --kind sso --protocol oidc --slug grafana --name Grafana \
    --url https://grafana.apps.hsulab.net --role member \
    --redirect-uri https://grafana.apps.hsulab.net/login/generic_oauth
  hsulab app create --kind hosted --via direct --slug notebook --name Notebook --upstream 10.70.20.15:8888
  hsulab app create --kind hosted --via connect --slug lab-gpu --name "GPU Jupyter" \
    --machine gpu-01 --service jupyter --access roles --role member`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			kind, err := opts.resolveKind()
			if err != nil {
				return err
			}
			if opts.name == "" {
				return clierr.UsageError("%s", msg.T("create_needs", "--name"))
			}
			if kind == kindHosted {
				return createHosted(cmd, f, opts)
			}
			for _, flag := range route.HostedOnlyFlags {
				if cmd.Flags().Changed(flag) {
					return clierr.UsageError("%s", msg.T("hosted_only_flag", "--"+flag))
				}
			}
			return createApp(cmd, f, opts, kind)
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&opts.kind, "kind", "", "bookmark, sso or hosted (required)")
	flags.StringVar(&opts.appType, "type", "", "API type: bookmark, oidc, saml or forward-auth")
	_ = flags.MarkHidden("type")
	flags.StringVar(&opts.slug, "slug", "", "URL-safe identifier (bookmark, sso: required)")
	flags.StringVar(&opts.name, "name", "", "display name (required)")
	flags.StringVar(&opts.description, "description", "", "short description")
	flags.StringVar(&opts.url, "url", "", "where it lives (bookmark, sso: required)")
	flags.StringVar(&opts.protocol, "protocol", "", "sso: oidc or saml; hosted --via direct: http (default) or https")
	flags.StringSliceVar(&opts.redirects, "redirect-uri", nil, "sso oidc: exact callback URL (repeatable)")
	flags.StringSliceVar(&opts.postLogout, "post-logout-uri", nil, "sso oidc: exact post-logout URL (repeatable)")
	flags.StringSliceVar(&opts.scopes, "scope", []string{"openid", "profile", "email", "roles"}, "sso oidc: allowed scopes")
	flags.StringVar(&opts.authMethod, "auth-method", "client_secret_basic", "sso oidc: client_secret_basic, client_secret_post or none")
	flags.StringVar(&opts.signing, "signing-alg", "ES256", "sso oidc: ES256 or RS256")
	flags.BoolVar(&opts.noPKCE, "no-pkce", false, "sso oidc: do not require PKCE")
	flags.BoolVar(&opts.freshStrongAuth, "fresh-strong-auth", false, "sso oidc: require fresh strong authentication at each sign-in (requires --redirect-uri)")
	flags.StringVar(&opts.metadata, "metadata", "", "sso saml: SP metadata XML, @file or - for stdin")
	flags.StringVar(&opts.nameID, "name-id", "subject", "sso saml: NameID subject, username or email")
	flags.BoolVar(&opts.encrypted, "encrypted", false, "sso saml: encrypt assertions")
	opts.hosted = route.RegisterHosted(cmd)
	flags.Lookup("role").Usage = "who may use it (repeatable): sso: who may sign in; bookmark: who sees it; hosted: with --access roles"
	flags.Lookup("category").Usage = "類別: the app directory category (bookmark, sso: required)"
	_ = cmd.RegisterFlagCompletionFunc("kind", cobra.FixedCompletions([]string{kindBookmark, kindSSO, kindHosted}, cobra.ShellCompDirectiveNoFileComp))
	_ = cmd.RegisterFlagCompletionFunc("protocol", cobra.FixedCompletions([]string{"oidc", "saml", "http", "https"}, cobra.ShellCompDirectiveNoFileComp))
	return cmd
}

// resolveKind reads --kind, or the older --type.
func (o *createOptions) resolveKind() (string, error) {
	if o.kind != "" && o.appType != "" {
		return "", clierr.UsageError("%s", msg.T("kind_or_type"))
	}
	if o.appType != "" {
		switch strings.ToLower(o.appType) {
		case "bookmark":
			return kindBookmark, nil
		case "oidc", "saml":
			o.protocol = strings.ToLower(o.appType)
			return kindSSO, nil
		case "forward-auth", "forward_auth":
			return kindGateway, nil
		}
		return "", clierr.UsageError("%s", msg.T("bad_type"))
	}
	switch strings.ToLower(o.kind) {
	case kindBookmark, kindSSO, kindHosted:
		return strings.ToLower(o.kind), nil
	case "":
		return "", clierr.UsageError("%s", msg.T("create_needs", "--kind"))
	}
	return "", clierr.UsageError("%s", msg.T("bad_kind"))
}

func createApp(cmd *cobra.Command, f *cmdutil.Factory, o *createOptions, kind string) error {
	h := o.hosted
	if o.slug == "" || o.url == "" {
		return clierr.UsageError("%s", msg.T("create_needs", "--slug, --url"))
	}
	if h.Category() == "" {
		return clierr.UsageError("%s", msg.T("create_needs", "--category"))
	}
	if len(h.Roles()) == 0 {
		return clierr.UsageError("%s", msg.T("create_needs", "--role"))
	}
	input := portal.CreateApplication{Slug: o.slug, Name: o.name, Category: h.Category(), Url: o.url}
	switch kind {
	case kindBookmark:
		input.Type = portal.CreateApplicationTypeBOOKMARK
	case kindGateway:
		input.Type = portal.CreateApplicationTypeFORWARDAUTH
	case kindSSO:
		settings, appType, err := o.ssoSettings(cmd, f)
		if err != nil {
			return err
		}
		input.Type, input.ProtocolSettings = appType, settings
	}
	if kind != kindSSO {
		for _, flag := range ssoOnlyFlags {
			if cmd.Flags().Changed(flag) {
				return clierr.UsageError("%s", msg.T("sso_only_flag", "--"+flag))
			}
		}
	}
	if o.description != "" {
		input.Description = &o.description
	}
	for _, r := range h.Roles() {
		input.Roles = append(input.Roles, portal.CreateApplicationRoles(r))
	}
	if cmd.Flags().Changed("directory-role") {
		roles := make([]portal.CreateApplicationDirectoryRoles, 0, len(h.DirectoryRoles()))
		for _, r := range h.DirectoryRoles() {
			roles = append(roles, portal.CreateApplicationDirectoryRoles(r))
		}
		input.DirectoryRoles = &roles
	}
	svc, err := newService(f)
	if err != nil {
		return err
	}
	created := &portal.Application{}
	if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: appsPath, Body: input}, created); err != nil {
		return err
	}
	// Directory placement the create body has no field for.
	if cmd.Flags().Changed("listed") {
		if err := svc.client.Do(cmd.Context(), api.Request{
			Method: http.MethodPatch, Path: appsPath + "/" + created.Id.String(), Body: map[string]any{"listed": h.Listed()},
		}, nil); err != nil {
			return err
		}
	}
	// The create response has no enabled state; read it back so the next step is right.
	status := readStatus(cmd.Context(), svc, created.Id.String())
	status.Next = nextStep(created.Slug, created.Type, input.ProtocolSettings != nil, status.Enabled)
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	out := map[string]any{"application": created, "kind": kind, "enabled": status.Enabled, "next": status.Next}
	return printer.Print(out, func(t *output.Table) {
		t.Field(msg.T("label_created"), created.Name+" ("+created.Slug+")")
		t.Field(msg.T("label_kind"), kind)
		t.Field("ID", created.Id.String())
		status.print(t)
		switch created.Type {
		case portal.ApplicationTypeOIDC:
			t.Field(msg.T("label_sso_info"), msg.T("info_oidc", created.Slug))
		case portal.ApplicationTypeSAML:
			t.Field(msg.T("label_sso_info"), msg.T("info_saml", created.Slug))
		}
	})
}

// appStatus is whether an application is enabled and, while it is not, the command that makes
// it usable. Enabled is nil when the state could not be read.
type appStatus struct {
	Enabled *bool
	Next    string
}

func readStatus(ctx context.Context, svc service, id string) appStatus {
	a, err := svc.find(ctx, id)
	if err != nil {
		return appStatus{}
	}
	return appStatus{Enabled: &a.Enabled}
}

// nextStep is what makes a new application usable: nothing when it is enabled; an SSO app
// without settings needs them first, and set-oidc/set-saml --enable saves and enables in one
// step; anything else is enabled directly.
func nextStep(slug string, appType portal.ApplicationType, settingsGiven bool, enabled *bool) string {
	switch {
	case enabled != nil && *enabled:
		return ""
	case appType == portal.ApplicationTypeOIDC && !settingsGiven:
		return "hsulab app sso set-oidc " + slug + " --redirect-uri <url> --enable"
	case appType == portal.ApplicationTypeSAML && !settingsGiven:
		return "hsulab app sso set-saml " + slug + " --metadata @sp-metadata.xml --enable"
	}
	return "hsulab app enable " + slug
}

func (s appStatus) print(t *output.Table) {
	switch {
	case s.Enabled == nil:
	case *s.Enabled:
		t.Field(msg.T("label_status"), msg.T("status_enabled"))
	default:
		t.Field(msg.T("label_status"), msg.T("status_disabled"))
	}
	if s.Next != "" {
		t.Field(msg.T("label_next"), s.Next)
	}
}

var ssoOnlyFlags = []string{"redirect-uri", "post-logout-uri", "scope", "auth-method", "signing-alg", "no-pkce", "fresh-strong-auth", "metadata", "name-id", "encrypted"}

// ssoSettings builds the protocol settings when they are given at creation (nil otherwise).
func (o *createOptions) ssoSettings(cmd *cobra.Command, f *cmdutil.Factory) (*portal.ApplicationSsoSettings, portal.CreateApplicationType, error) {
	changed := cmd.Flags().Changed
	switch strings.ToLower(o.protocol) {
	case "oidc":
		if changed("metadata") || changed("name-id") || changed("encrypted") {
			return nil, "", clierr.UsageError("%s", msg.T("saml_flag_on_oidc"))
		}
		if len(o.redirects) == 0 {
			if changed("fresh-strong-auth") {
				return nil, "", clierr.UsageError("%s", msg.T("create_needs", "--redirect-uri"))
			}
			return nil, portal.CreateApplicationTypeOIDC, nil
		}
		settings := oidcSettings(o.redirects, o.postLogout, o.scopes, o.authMethod, o.signing, o.noPKCE)
		if changed("fresh-strong-auth") {
			settings.FreshStrongAuth = &o.freshStrongAuth
		}
		var union portal.ApplicationSsoSettings
		if err := union.FromOidcApplicationSettings(settings); err != nil {
			return nil, "", err
		}
		return &union, portal.CreateApplicationTypeOIDC, nil
	case "saml":
		for _, flag := range []string{"redirect-uri", "post-logout-uri", "scope", "auth-method", "signing-alg", "no-pkce", "fresh-strong-auth"} {
			if changed(flag) {
				return nil, "", clierr.UsageError("%s", msg.T("oidc_flag_on_saml"))
			}
		}
		if o.metadata == "" {
			return nil, portal.CreateApplicationTypeSAML, nil
		}
		xml, err := cmdutil.ReadInput(f.IOStreams, o.metadata)
		if err != nil {
			return nil, "", err
		}
		settings := samlSettings(string(xml), o.nameID, o.encrypted)
		var union portal.ApplicationSsoSettings
		if err := union.FromSamlApplicationSettings(settings); err != nil {
			return nil, "", err
		}
		return &union, portal.CreateApplicationTypeSAML, nil
	}
	return nil, "", clierr.UsageError("%s", msg.T("sso_needs_protocol"))
}

func createHosted(cmd *cobra.Command, f *cmdutil.Factory, o *createOptions) error {
	if o.url != "" {
		return clierr.UsageError("%s", msg.T("hosted_no_url"))
	}
	for _, flag := range ssoOnlyFlags {
		if cmd.Flags().Changed(flag) {
			return clierr.UsageError("%s", msg.T("sso_only_flag", "--"+flag))
		}
	}
	protocol := strings.ToLower(o.protocol)
	if protocol == "oidc" || protocol == "saml" {
		return clierr.UsageError("%s", msg.T("hosted_protocol"))
	}
	created, err := o.hosted.Create(cmd, f, o.name, o.slug, protocol)
	if err != nil {
		return err
	}
	svc, err := newService(f)
	if err != nil {
		return err
	}
	slug := ""
	if apps, err := svc.list(cmd.Context(), false); err == nil {
		for _, a := range apps {
			if a.Id.String() == created.ApplicationID {
				slug = a.Slug
			}
		}
	}
	if o.description != "" {
		if err := svc.client.Do(cmd.Context(), api.Request{
			Method: http.MethodPatch, Path: appsPath + "/" + created.ApplicationID, Body: map[string]any{"description": o.description},
		}, nil); err != nil {
			return err
		}
	}
	status := readStatus(cmd.Context(), svc, created.ApplicationID)
	if slug != "" {
		status.Next = nextStep(slug, "", true, status.Enabled)
	}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	result := map[string]any{
		"application": map[string]string{"id": created.ApplicationID, "slug": slug},
		"route":       created.Route, "url": created.URL, "via": created.Via, "published": created.Published,
		"enabled": status.Enabled, "next": status.Next,
	}
	return printer.Print(result, func(t *output.Table) {
		t.Field(msg.T("label_created"), created.Route.Name+" ("+slug+")")
		t.Field(msg.T("label_kind"), kindHosted+"/"+created.Via)
		t.Field(msg.T("label_url"), created.URL)
		t.Field(msg.T("label_upstream"), route.UpstreamText(created.Route))
		t.Field("ID", created.ApplicationID)
		status.print(t)
	})
}
