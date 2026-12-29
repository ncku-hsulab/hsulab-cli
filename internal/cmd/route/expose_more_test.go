package route

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/whoami"
)

// underRoot mounts service (and its expose alias) under a root command, as in the real tree, so subcommands and the
// positional port are resolved the same way.
func underRoot(f *cmdutil.Factory) *cobra.Command {
	root := &cobra.Command{Use: "hsulab", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(NewServiceCmd(f))
	return root
}

// newExposeCmd is the service command as `hsulab expose` runs it: temporary.
func newExposeCmd(f *cmdutil.Factory) *cobra.Command {
	c := NewServiceCmd(f)
	_ = c.Flags().Set("temporary", "true")
	return c
}

func TestExposeSubcommandsAndUsage(t *testing.T) {
	portal := &fakePortal{network: "10.1.2.0/24", taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	if err := env.Run(underRoot, "expose", "list"); err != nil {
		t.Fatalf("expose list: %v", err)
	}
	if !strings.Contains(env.Out.String(), `"exposures": []`) {
		t.Fatalf("list output: %s", env.Out)
	}
	if err := env.Run(underRoot, "expose", "stop", "nothing", "--yes"); err == nil || err.Code != "not_found" {
		t.Fatalf("expose stop must reach the stop subcommand, got %v", err)
	}
	err := env.Run(underRoot, "expose")
	if err == nil || err.Exit != clierr.ExitUsage || !strings.Contains(err.Hint, "hsulab service 8080 --temporary") || strings.Contains(err.Error(), "arg(s)") {
		t.Fatalf("bare expose must explain itself, got %+v", err)
	}
	if err := env.Run(underRoot, "expose", "lst"); err == nil || !strings.Contains(err.Hint, "list") {
		t.Fatalf("a typo must point at the subcommands, got %+v", err)
	}
	if err := env.Run(underRoot, "expose", "--test", "8080"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("--test takes no port, got %v", err)
	}
}

// The default is the public internet; without a WAN entrypoint it falls back and says so.
func TestExposeDefaultsToTheInternet(t *testing.T) {
	fastLease(t)
	listener, cidr := localListener(t)
	defer func() { _ = listener.Close() }()
	accept(listener)
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	for _, wan := range []bool{true, false} {
		portal := &fakePortal{network: cidr, probeOK: true, taken: map[string]bool{}, wan: wan}
		env := cmdtest.New(t, portal, nil)
		env.Factory.Output.Format = "table"
		run := start(env, "--via", "direct", port, "--subdomain", "pub")
		eventually(t, "the route", func() bool { return strings.Contains(run.stderr.String(), "Press Ctrl-C") })
		run.cancel()
		if err := run.wait(t); err != nil {
			t.Fatal(err)
		}
		want, works := "WAN", "public internet"
		if !wan {
			want, works = "INTERNAL", "lab network or VPN only"
			if !strings.Contains(run.stderr.String(), "no public (WAN) entrypoint") {
				t.Errorf("the fallback must be explained:\n%s", run.stderr)
			}
		}
		if portal.created["ingress"] != want {
			t.Errorf("wan=%v: ingress %v", wan, portal.created["ingress"])
		}
		if out := env.Out.String(); !strings.Contains(out, works) || !strings.Contains(out, "Ctrl-C") {
			t.Errorf("the table must say where the URL works and how to stop:\n%s", out)
		}
		if !strings.Contains(run.stderr.String(), "removed from the gateway") {
			t.Errorf("stopping must report the gateway removal:\n%s", run.stderr)
		}
	}
	// An explicit --ingress wan without a WAN entrypoint is an error, not a fallback.
	portal := &fakePortal{network: cidr, probeOK: true, taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	if err := env.Run(newExposeCmd, "--via", "direct", port, "--ingress", "wan"); err == nil || err.Code != "wan_ingress_not_configured" {
		t.Fatalf("got %v", err)
	}
}

// --test: the built-in server is exposed, and a request signed like the gateway's verifies.
func TestExposeTestServerVerifiesTheGatewaySignature(t *testing.T) {
	fastLease(t)
	_, cidr := localListener(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding
	portal := &fakePortal{
		network: cidr, probeOK: true, taken: map[string]bool{}, wan: true,
		jwks: `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"gw-1","x":"` + b64.EncodeToString(pub) + `"}]}`,
	}
	env := cmdtest.New(t, portal, nil)
	run := start(env, "--via", "direct", "--test", "--subdomain", "whoami")
	eventually(t, "the route", func() bool { return strings.Contains(run.stderr.String(), "Press Ctrl-C") })
	created, _, _, _ := portal.state()
	if created["name"] != "hsulab service --test" || created["lease"] != "temporary" {
		t.Fatalf("created: %v", created)
	}
	upstream := created["upstream"].(map[string]any)
	address := net.JoinHostPort(upstream["host"].(string), strconv.Itoa(int(upstream["port"].(float64))))

	manager, err := env.Factory.Auth()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	header, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": "gw-1"})
	claims, _ := json.Marshal(map[string]any{
		"iss": manager.Portal, "aud": "whoami.apps.hsulab.net", "sub": "u-1",
		"preferred_username": "alice", "email": "alice@hsulab.test", "name": "Alice", "roles": []string{"member"}, "iat": now, "exp": now + 60, "jti": "j",
	})
	input := b64.EncodeToString(header) + "." + b64.EncodeToString(claims)
	sig, err := priv.Sign(rand.Reader, []byte(input), crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+address+"/api/whoami", nil)
	req.Host = "whoami.apps.hsulab.net"
	req.Header.Set("X-HsuLab-Identity", input+"."+b64.EncodeToString(sig))
	req.Header.Set("X-Auth-Request-User", "u-1")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	var report whoami.Report
	if err := json.Unmarshal(body, &report); err != nil || report.Signature.Status != "verified" || report.Identity.Username != "alice" {
		t.Fatalf("whoami: %s", body)
	}
	run.cancel()
	if err := run.wait(t); err != nil {
		t.Fatal(err)
	}
	if conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(context.Background(), "tcp", address); err == nil {
		_ = conn.Close()
		t.Fatal("the test server must stop with the command")
	}
}

func TestRouteDeleteReportsTheGatewayRemoval(t *testing.T) {
	portal := &fakePortal{network: "10.1.2.0/24", taken: map[string]bool{}, created: map[string]any{"hostnameLabel": "notebook"}}
	env := cmdtest.New(t, portal, nil)
	env.Factory.Output.Format = "table"
	if err := env.Run(NewCmd, "delete", "notebook", "--yes"); err != nil {
		t.Fatal(err)
	}
	if out := env.Out.String(); !strings.Contains(out, "removed from the gateway") || !strings.Contains(out, "v6") || strings.Contains(out, "route publish") {
		t.Fatalf("output:\n%s", out)
	}
}

// Since Gateway v2 a change takes effect when it is saved: `route publish` only says so.
func TestRoutePublishIsANoOp(t *testing.T) {
	portal := &fakePortal{network: "10.1.2.0/24", taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	if err := env.Run(NewCmd, "publish", "--yes"); err != nil {
		t.Fatal(err)
	}
	if portal.publishes != 0 || !strings.Contains(env.ErrOut.String(), "take effect when they are saved") {
		t.Fatalf("publishes=%d stderr:\n%s", portal.publishes, env.ErrOut)
	}
}

func TestNamedServiceAudience(t *testing.T) {
	var access accessFlags
	cmd := &cobra.Command{}
	access.register(cmd, true)
	if err := cmd.ParseFlags([]string{"--member-id", "10000000-0000-4000-8000-000000000001"}); err != nil {
		t.Fatal(err)
	}
	var input portal.AppRouteInput
	if err := access.apply(&input); err != nil || input.Access != nil || input.AccessPolicy == nil || !input.AccessPolicy.Members.RolesOnly || len(*input.AccessPolicy.Members.UserIds) != 1 || input.AccessPolicy.Externals.Enabled {
		t.Fatal("wrong audience", err)
	}
	access.members = []string{}
	if err := access.apply(&input); err == nil {
		t.Fatal("empty audience")
	}
}
