package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// ServerConfig is what the Portal advertises for CLI sign-in (GET /api/v1/cli/config) plus
// the OpenID Provider endpoints from discovery.
type ServerConfig struct {
	Issuer         string `json:"issuer"`
	ClientID       string `json:"clientId"`
	PortalResource string `json:"portalResource"`
	// WebsiteResource and WebsiteAPIBase are empty when the Portal has no website API.
	WebsiteResource string `json:"websiteResource,omitempty"`
	WebsiteAPIBase  string `json:"websiteApiBase,omitempty"`

	AuthorizationEndpoint       string `json:"authorizationEndpoint"`
	TokenEndpoint               string `json:"tokenEndpoint"`
	DeviceAuthorizationEndpoint string `json:"deviceAuthorizationEndpoint,omitempty"`
	RevocationEndpoint          string `json:"revocationEndpoint,omitempty"`
}

// cliConfig is the body of GET /api/v1/cli/config. The Portal keeps that operation out of its
// public OpenAPI document (it is internal), so the CLI declares the fields it reads here.
type cliConfig struct {
	ClientID        string  `json:"clientId"`
	Issuer          *string `json:"issuer"`
	PortalResource  string  `json:"portalResource"`
	WebsiteAPIBase  *string `json:"websiteApiBase"`
	WebsiteResource *string `json:"websiteResource"`
}

type discoveryDocument struct {
	Issuer                      string `json:"issuer"`
	AuthorizationEndpoint       string `json:"authorization_endpoint"`
	TokenEndpoint               string `json:"token_endpoint"`
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint"`
	RevocationEndpoint          string `json:"revocation_endpoint"`
}

// Discover reads the Portal's CLI settings and the issuer's discovery document.
func Discover(ctx context.Context, client *http.Client, portalURL string) (ServerConfig, error) {
	var cli cliConfig
	if err := getJSON(ctx, client, strings.TrimRight(portalURL, "/")+"/api/v1/cli/config", &cli); err != nil {
		return ServerConfig{}, fmt.Errorf("read CLI settings from %s: %w", portalURL, err)
	}
	if cli.Issuer == nil || *cli.Issuer == "" || cli.ClientID == "" || cli.PortalResource == "" {
		return ServerConfig{}, fmt.Errorf("%s does not offer CLI sign-in", portalURL)
	}
	issuer := *cli.Issuer
	var doc discoveryDocument
	wellKnown := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	if err := getJSON(ctx, client, wellKnown, &doc); err != nil {
		return ServerConfig{}, fmt.Errorf("read OpenID configuration: %w", err)
	}
	if doc.Issuer != issuer {
		return ServerConfig{}, fmt.Errorf("issuer mismatch: Portal says %q, discovery says %q", issuer, doc.Issuer)
	}
	for _, endpoint := range []string{doc.AuthorizationEndpoint, doc.TokenEndpoint} {
		if err := requireSecureURL(endpoint); err != nil {
			return ServerConfig{}, err
		}
	}
	cfg := ServerConfig{
		Issuer:                      issuer,
		ClientID:                    cli.ClientID,
		PortalResource:              cli.PortalResource,
		AuthorizationEndpoint:       doc.AuthorizationEndpoint,
		TokenEndpoint:               doc.TokenEndpoint,
		DeviceAuthorizationEndpoint: doc.DeviceAuthorizationEndpoint,
		RevocationEndpoint:          doc.RevocationEndpoint,
	}
	if cli.WebsiteResource != nil && cli.WebsiteAPIBase != nil {
		if err := requireSecureURL(*cli.WebsiteAPIBase); err != nil {
			return ServerConfig{}, err
		}
		// Commands use absolute paths (/api/v1/…), so keep only the origin of the API base.
		base, _ := url.Parse(*cli.WebsiteAPIBase)
		cfg.WebsiteResource = *cli.WebsiteResource
		cfg.WebsiteAPIBase = base.Scheme + "://" + base.Host
	}
	return cfg, nil
}

func requireSecureURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("server advertised an invalid URL %q", raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	host := u.Hostname()
	if u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1" ||
		strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".test")) {
		return nil
	}
	return fmt.Errorf("server advertised a non-HTTPS URL %q", raw)
}

func getJSON(ctx context.Context, client *http.Client, target string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: HTTP %d", target, res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(out)
}
