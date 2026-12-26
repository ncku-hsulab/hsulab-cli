package application

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

func newSSOCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sso",
		Short: "Show and configure an application's OIDC or SAML settings",
	}
	cmd.AddCommand(newSSOGetCmd(f), newSetOIDCCmd(f), newSetSAMLCmd(f),
		newSecretCmd(f, "secret", "Create a client secret (shown once)"),
		newSecretCmd(f, "rotate", "Rotate the signing certificate or client credentials"),
		newSecretCmd(f, "revoke", "Revoke the application's credentials immediately"))
	return cmd
}

func (s service) sso(ctx context.Context, id string) (*portal.ApplicationSso, error) {
	out := &portal.ApplicationSso{}
	return out, s.client.Do(ctx, api.Request{Method: http.MethodGet, Path: appsPath + "/" + id + "/sso"}, out)
}

func (s service) writeSSO(ctx context.Context, id string, version int, settings portal.ApplicationSsoSettings) (*portal.ApplicationSso, error) {
	out := &portal.ApplicationSso{}
	return out, s.client.Do(ctx, api.Request{
		Method: http.MethodPut, Path: appsPath + "/" + id + "/sso",
		Body: portal.ApplicationSsoWrite{Version: version, Settings: settings},
	}, out)
}

func newSSOGetCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "get <app>",
		Short: "Show connection details: issuer, discovery URL, client ID or SAML metadata",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			a, err := svc.find(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			sso, err := svc.sso(cmd.Context(), a.Id.String())
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(sso, func(t *output.Table) {
				field := func(name string, value *string) {
					if value != nil {
						t.Field(name, *value)
					}
				}
				t.Field(msg.T("label_application"), a.Name)
				t.Field(msg.T("label_source"), string(sso.Source))
				t.Field(msg.T("label_available"), strconv.FormatBool(sso.Available))
				t.Field("Issuer", sso.Issuer)
				field("Discovery URL", sso.DiscoveryUrl)
				field("Client ID", sso.ClientId)
				t.Field(msg.T("label_has_secret"), strconv.FormatBool(sso.HasSecret))
				field("Entity ID", sso.EntityId)
				field("SSO URL", sso.SsoUrl)
				field("Metadata URL", sso.MetadataUrl)
				field(msg.T("label_cert_expires"), sso.CertificateExpiresAt)
				t.Field(msg.T("label_version"), strconv.Itoa(sso.Version))
			})
		},
	}
}

func newSetOIDCCmd(f *cmdutil.Factory) *cobra.Command {
	var redirects, postLogout, scopes []string
	var authMethod, signing string
	var noPKCE, freshStrongAuth, enable bool
	cmd := &cobra.Command{
		Use:   "set-oidc <app>",
		Short: "Configure OpenID Connect for an application",
		Long: `Replace the application's OIDC settings. Callback URLs must match exactly (https, or http
only on localhost). Public clients (--auth-method none) cannot receive refresh tokens.
A disabled application rejects every sign-in; --enable enables it after saving.`,
		Example: `  hsulab app sso set-oidc grafana --redirect-uri https://grafana.apps.hsulab.net/login/generic_oauth --enable
  hsulab app sso set-oidc my-spa --auth-method none --redirect-uri http://localhost:5173/callback`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			settings := oidcSettings(redirects, postLogout, scopes, authMethod, signing, noPKCE)
			if cmd.Flags().Changed("fresh-strong-auth") {
				settings.FreshStrongAuth = &freshStrongAuth
			}
			var union portal.ApplicationSsoSettings
			if err := union.FromOidcApplicationSettings(settings); err != nil {
				return err
			}
			return saveSSO(cmd.Context(), f, args[0], union, enable)
		},
	}
	flags := cmd.Flags()
	flags.BoolVar(&enable, "enable", false, "enable the application after saving (no effect when it is already enabled)")
	flags.StringSliceVar(&redirects, "redirect-uri", nil, "exact callback URL (repeatable, required)")
	flags.StringSliceVar(&postLogout, "post-logout-uri", nil, "exact post-logout URL (repeatable)")
	flags.StringSliceVar(&scopes, "scope", []string{"openid", "profile", "email", "roles"}, "allowed scopes")
	flags.StringVar(&authMethod, "auth-method", "client_secret_basic", "client_secret_basic, client_secret_post or none")
	flags.StringVar(&signing, "signing-alg", "ES256", "ID token signing algorithm: ES256 or RS256")
	flags.BoolVar(&noPKCE, "no-pkce", false, "do not require PKCE (confidential HTTPS clients only)")
	flags.BoolVar(&freshStrongAuth, "fresh-strong-auth", false, "require fresh strong authentication at each sign-in (omit to keep the current setting, =false to disable)")
	_ = cmd.MarkFlagRequired("redirect-uri")
	return cmd
}

func newSetSAMLCmd(f *cmdutil.Factory) *cobra.Command {
	var metadata, nameID string
	var encrypted, enable bool
	cmd := &cobra.Command{
		Use:     "set-saml <app>",
		Short:   "Configure SAML for an application from its service-provider metadata",
		Long:    `Replace the application's SAML settings. A disabled application rejects every sign-in; --enable enables it after saving.`,
		Example: `  hsulab app sso set-saml nas --metadata @sp-metadata.xml --name-id username --enable`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			xml, err := cmdutil.ReadInput(f.IOStreams, metadata)
			if err != nil {
				return err
			}
			settings := samlSettings(string(xml), nameID, encrypted)
			var union portal.ApplicationSsoSettings
			if err := union.FromSamlApplicationSettings(settings); err != nil {
				return err
			}
			return saveSSO(cmd.Context(), f, args[0], union, enable)
		},
	}
	flags := cmd.Flags()
	flags.BoolVar(&enable, "enable", false, "enable the application after saving (no effect when it is already enabled)")
	flags.StringVar(&metadata, "metadata", "", "SP metadata XML, @file or - for stdin (required)")
	flags.StringVar(&nameID, "name-id", "subject", "NameID: subject, username or email")
	flags.BoolVar(&encrypted, "encrypted", false, "encrypt assertions")
	_ = cmd.MarkFlagRequired("metadata")
	return cmd
}

// savedSSO is the saved settings with the application's enabled state and, while it is
// disabled, the command that enables it.
type savedSSO struct {
	*portal.ApplicationSso
	Enabled bool   `json:"enabled"`
	Next    string `json:"next,omitempty"`
}

func saveSSO(ctx context.Context, f *cmdutil.Factory, ref string, settings portal.ApplicationSsoSettings, enable bool) error {
	svc, err := newService(f)
	if err != nil {
		return err
	}
	a, err := svc.find(ctx, ref)
	if err != nil {
		return err
	}
	current, err := svc.sso(ctx, a.Id.String())
	if err != nil {
		return err
	}
	saved, err := svc.writeSSO(ctx, a.Id.String(), current.Version, settings)
	if err != nil {
		return err
	}
	result := savedSSO{ApplicationSso: saved, Enabled: a.Enabled}
	if enable && !a.Enabled {
		if err := svc.client.Do(ctx, api.Request{Method: http.MethodPost, Path: appsPath + "/" + a.Id.String() + "/enable"}, nil); err != nil {
			failed := *clierr.AsError(err)
			failed.Message = msg.T("saved_enable_failed", failed.Error())
			failed.Hint = "hsulab app enable " + a.Slug
			return &failed
		}
		result.Enabled = true
	}
	if !result.Enabled {
		result.Next = "hsulab app enable " + a.Slug
	}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(result, func(t *output.Table) {
		t.Field(msg.T("label_saved"), a.Name)
		if saved.ClientId != nil {
			t.Field("Client ID", *saved.ClientId)
		}
		if saved.DiscoveryUrl != nil {
			t.Field("Discovery URL", *saved.DiscoveryUrl)
		}
		if saved.MetadataUrl != nil {
			t.Field("IdP metadata", *saved.MetadataUrl)
		}
		t.Field(msg.T("label_version"), strconv.Itoa(saved.Version))
		enabled := result.Enabled
		appStatus{Enabled: &enabled, Next: result.Next}.print(t)
	})
}

func newSecretCmd(f *cmdutil.Factory, action, short string) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   action + " <app>",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			a, err := svc.find(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			current, err := svc.sso(cmd.Context(), a.Id.String())
			if err != nil {
				return err
			}
			if action != "secret" || current.HasSecret {
				question := msg.T("confirm_credentials_"+action, a.Name)
				if err := cmdutil.Confirm(f.IOStreams, yes, question); err != nil {
					return err
				}
			}
			body := map[string]int{"version": current.Version}
			path := appsPath + "/" + a.Id.String() + "/sso/" + action
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			if action == "secret" {
				secret := &portal.ApplicationSsoSecret{}
				if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: path, Body: body}, secret); err != nil {
					return err
				}
				return printer.Print(secret, func(t *output.Table) {
					t.Field(msg.T("label_client_secret"), secret.Secret)
					t.Field(msg.T("label_note"), msg.T("secret_shown_once"))
				})
			}
			updated := &portal.ApplicationSso{}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: path, Body: body}, updated); err != nil {
				return err
			}
			return printer.Print(updated, func(t *output.Table) {
				t.Field(msg.T("label_done"), action+" "+a.Name)
				t.Field(msg.T("label_version"), strconv.Itoa(updated.Version))
			})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

func oidcSettings(redirects, postLogout, scopes []string, authMethod, signing string, noPKCE bool) portal.OidcApplicationSettings {
	settings := portal.OidcApplicationSettings{
		Type:             "OIDC",
		RedirectUris:     redirects,
		AuthMethod:       portal.OidcApplicationSettingsAuthMethod(authMethod),
		SigningAlgorithm: portal.OidcApplicationSettingsSigningAlgorithm(strings.ToUpper(signing)),
	}
	pkce := !noPKCE
	settings.PkceRequired = &pkce
	logout := nonNil(postLogout)
	settings.PostLogoutRedirectUris = &logout
	for _, s := range scopes {
		settings.Scopes = append(settings.Scopes, portal.OidcApplicationSettingsScopes(s))
	}
	return settings
}

func samlSettings(xml, nameID string, encrypted bool) portal.SamlApplicationSettings {
	settings := portal.SamlApplicationSettings{Type: "SAML", SpMetadata: xml, Encrypted: &encrypted}
	id := portal.SamlApplicationSettingsNameId(nameID)
	settings.NameId = &id
	return settings
}
