package route

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
)

// fakePortal serves the app-route endpoints `expose` uses and records the requests.
type fakePortal struct {
	mu        sync.Mutex
	network   string
	created   map[string]any
	published bool
	probeOK   bool
	taken     map[string]bool
}

func (p *fakePortal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer portal-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == basePath:
		_, _ = io.WriteString(w, `{"allowAnyUpstream":false,"changes":[],"configured":true,"gateways":[{"agentId":"g","appliedVersion":4,"certificateNotAfter":null,"lastError":null,"lastSeenAt":"2026-11-28T00:00:00Z","online":true}],"internalSuffix":"int.hsulab.net",
			"networks":[{"cidr":"`+p.network+`","id":"6a7d0b8e-6f6e-4b8a-9b63-0f0c2b8f6a11","label":"lab","routes":0}],
			"othersPending":false,"published":{"publishedAt":"2026-11-28T00:00:00Z","version":4},"roles":[],"routes":[],
			"suffix":"apps.hsulab.net","upstreamPolicyChanged":false,"wanAddress":null,"wanConfigured":false}`)
	case r.Method == http.MethodPost && r.URL.Path == basePath+"/probe":
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"id":"6a7d0b8e-6f6e-4b8a-9b63-0f0c2b8f6a99"}`)
	case r.Method == http.MethodGet && r.URL.Path == basePath+"/probe/6a7d0b8e-6f6e-4b8a-9b63-0f0c2b8f6a99":
		tcp := "refused"
		if p.probeOK {
			tcp = "ok"
		}
		_, _ = io.WriteString(w, `{"id":"6a7d0b8e-6f6e-4b8a-9b63-0f0c2b8f6a99","status":"done","target":{"host":"x","insecure":false,"path":"/","port":1,"scheme":"http","websocket":false},"results":[{"gatewayId":"g","gatewayName":"g","tcp":"`+tcp+`","http":{"status":200},"tls":null,"websocket":"ok","latencyMs":3}]}`)
	case r.Method == http.MethodPost && r.URL.Path == basePath:
		body := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		label, _ := body["hostnameLabel"].(string)
		if p.taken[label] {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"hostname_exists"}`)
			return
		}
		p.created = body
		_, _ = io.WriteString(w, `{"access":"SSO","accessRoles":[],"applicationId":"6a7d0b8e-6f6e-4b8a-9b63-0f0c2b8f6a12","category":"","directoryRoles":[],
			"enabled":true,"hostname":"`+label+`.int.hsulab.net","hostnameLabel":"`+label+`","id":"6a7d0b8e-6f6e-4b8a-9b63-0f0c2b8f6a13",
			"ingress":"INTERNAL","listed":false,"name":"`+label+`","revision":1,"rules":[],"sourceAllowlist":[],"tokenHeader":null,
			"updatedAt":"2026-11-28T00:00:00Z","upstream":{"host":"10.1.2.3","port":8080,"scheme":"http","insecure":false}}`)
	case r.Method == http.MethodPost && r.URL.Path == basePath+"/publish":
		body := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["expectedVersion"] != float64(4) {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"gateway_version_conflict"}`)
			return
		}
		p.published = true
		_, _ = io.WriteString(w, `{"routes":1,"version":5}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"not_found"}`)
	}
}

// localListener listens on this machine's first non-loopback IPv4 address.
func localListener(t *testing.T) (net.Listener, string) {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if ok && ipNet.IP.To4() != nil && !ipNet.IP.IsLoopback() && !ipNet.IP.IsLinkLocalUnicast() {
			l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", ipNet.IP.String()+":0")
			if err != nil {
				continue
			}
			return l, ipNet.IP.String() + "/32"
		}
	}
	t.Skip("no non-loopback IPv4 address on this machine")
	return nil, ""
}

func TestExposeChecksCreatesAndPublishes(t *testing.T) {
	listener, cidr := localListener(t)
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	portal := &fakePortal{network: cidr, probeOK: true, taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	if err := env.Run(NewExposeCmd, strconv.Itoa(port), "--access", "roles", "--role", "member", "--rule", "/api:GET,POST=token"); err != nil {
		t.Fatalf("expose failed: %v\n%s", err, env.ErrOut)
	}
	if !portal.published {
		t.Fatal("route was not published")
	}
	label, _ := portal.created["hostnameLabel"].(string)
	if parts := strings.Split(label, "-"); len(parts) != 2 || len(parts[1]) != 8 {
		t.Fatalf("generated label %q is not <word>-<8 hex>", label)
	}
	if portal.created["access"] != "SSO_ROLES" || portal.created["ingress"] != "INTERNAL" {
		t.Fatalf("unexpected access settings: %v", portal.created)
	}
	rules, _ := portal.created["rules"].([]any)
	if len(rules) != 1 || rules[0].(map[string]any)["mode"] != "TOKEN" {
		t.Fatalf("rules not sent: %v", portal.created["rules"])
	}
	var result map[string]any
	if err := json.Unmarshal(env.Out.Bytes(), &result); err != nil || result["url"] == nil {
		t.Fatalf("machine output: %s", env.Out)
	}
}

func TestExposeRefusesWhenGatewayCannotReach(t *testing.T) {
	listener, cidr := localListener(t)
	defer func() { _ = listener.Close() }()
	portal := &fakePortal{network: cidr, probeOK: false, taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	err := env.Run(NewExposeCmd, strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
	if err == nil || err.Code != "gateway_cannot_reach" || err.Exit != clierr.ExitInvalid {
		t.Fatalf("want gateway_cannot_reach, got %v", err)
	}
	if portal.created != nil {
		t.Fatal("a route was created although the gateway cannot reach the service")
	}
}

func TestExposeRefusesOutsideApprovedNetworks(t *testing.T) {
	portal := &fakePortal{network: "192.0.2.0/24", taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	err := env.Run(NewExposeCmd, "8080")
	if err == nil || err.Code != "not_reachable_network" {
		t.Fatalf("want not_reachable_network, got %v", err)
	}
}

func TestExposeExplicitLabelConflict(t *testing.T) {
	portal := &fakePortal{network: "10.1.2.0/24", probeOK: true, taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	if err := env.Run(NewExposeCmd, "8080", "--host", "10.1.2.3", "--subdomain", "notebook", "--no-publish"); err != nil {
		t.Fatal(err)
	}
	portal.taken["notebook"] = true
	if err := env.Run(NewExposeCmd, "8080", "--host", "10.1.2.3", "--subdomain", "notebook"); err == nil || err.Code != "hostname_exists" || err.Exit != clierr.ExitConflict {
		t.Fatalf("explicit taken label must fail with hostname_exists, got %v", err)
	}
}

func TestParseRules(t *testing.T) {
	rules, err := parseRules([]string{"/api:get,post=sso-or-token", "/public=public"})
	if err != nil || len(rules) != 2 || rules[0].Mode != "SSO_OR_TOKEN" || len(rules[0].Methods) != 2 || len(rules[1].Methods) != 0 {
		t.Fatalf("parseRules: %+v %v", rules, err)
	}
	for _, bad := range []string{"api=token", "/api=never", "/api:FETCH=token", "/api"} {
		if _, err := parseRules([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
