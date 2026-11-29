// Package cmdtest runs commands against fake servers with in-memory streams, so command
// behavior (flags, requests, output, exit codes) is tested end to end without a real Portal.
package cmdtest

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/auth"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// Env is a signed-in CLI pointed at fake Portal and website servers.
type Env struct {
	Factory *cmdutil.Factory
	Out     *bytes.Buffer
	ErrOut  *bytes.Buffer
	In      *bytes.Buffer
}

// New signs a factory in to portal (and site, when non-nil). Access tokens are pre-cached, so
// handlers only see API calls.
func New(t *testing.T, portal, site http.Handler) *Env {
	t.Helper()
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	t.Setenv("HSULAB_CREDENTIAL_STORE", "file")
	t.Setenv("HSULAB_PORTAL", "")
	portalSrv := httptest.NewServer(portal)
	t.Cleanup(portalSrv.Close)
	server := auth.ServerConfig{ClientID: "hsulab-cli", PortalResource: "portal-api", TokenEndpoint: portalSrv.URL + "/token"}
	access := map[string]auth.AccessToken{"portal-api": {Token: "portal-token", Expiry: time.Now().Add(time.Hour)}}
	if site != nil {
		siteSrv := httptest.NewServer(site)
		t.Cleanup(siteSrv.Close)
		server.WebsiteResource, server.WebsiteAPIBase = "site-api", siteSrv.URL
		access["site-api"] = auth.AccessToken{Token: "site-token", Expiry: time.Now().Add(time.Hour)}
	}
	store, err := auth.NewStore()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(&auth.Credentials{Portal: portalSrv.URL, Server: server, RefreshToken: "rt", Access: access}); err != nil {
		t.Fatal(err)
	}
	streams, in, out, errOut := iostreams.Test()
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	f := &cmdutil.Factory{
		IOStreams: streams,
		Config:    func() (*config.Config, error) { return cfg, nil },
		HTTP:      func() *http.Client { return portalSrv.Client() },
		Browser:   func(string) error { return nil },
		Now:       time.Now,
	}
	f.Auth = func() (*auth.Manager, error) { return auth.NewManager(portalSrv.URL, store, portalSrv.Client()) }
	f.Output.Format = "json"
	return &Env{Factory: f, Out: out, ErrOut: errOut, In: in}
}

// Run executes a command built by build with args and returns its error as a CLI error.
func (e *Env) Run(build func(*cmdutil.Factory) *cobra.Command, args ...string) *clierr.Error {
	return e.RunContext(context.Background(), build, args...)
}

// RunContext is Run with a context, for commands that run until canceled.
func (e *Env) RunContext(ctx context.Context, build func(*cmdutil.Factory) *cobra.Command, args ...string) *clierr.Error {
	e.Out.Reset()
	e.ErrOut.Reset()
	cmd := build(e.Factory)
	cmd.SetArgs(args)
	cmd.SetOut(e.Out)
	cmd.SetErr(e.ErrOut)
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	if err := cmd.ExecuteContext(ctx); err != nil {
		return clierr.AsError(err)
	}
	return nil
}
