package route

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
)

const fakeRouteID = "6a7d0b8e-6f6e-4b8a-9b63-0f0c2b8f6a13"

// fakePortal serves the app-route endpoints `expose` uses and records the requests.
type fakePortal struct {
	mu         sync.Mutex
	network    string
	created    map[string]any
	creates    int
	publishes  int // calls to the deprecated publish endpoint; expose must make none
	probeOK    bool
	taken      map[string]bool
	heartbeats int
	deleted    bool
	// gone makes heartbeats answer 410 route_deleted (deleted on the web).
	gone bool
	// failBeats makes this many heartbeats fail with 503 first.
	failBeats int
	// wan says the Portal has a public entrypoint.
	wan bool
	// jwks is served at the gateway keys path, without authentication.
	jwks string
	// waiting makes a created route wait for its machine (status waiting_machine) for this many status
	// reads; ownerMismatch makes it report machine_owner_required instead of going live.
	waiting       int
	ownerMismatch bool
	syncs         int
}

func (p *fakePortal) state() (created map[string]any, creates, heartbeats int, deleted bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.created, p.creates, p.heartbeats, p.deleted
}

func (p *fakePortal) routeJSON() string {
	label, _ := p.created["hostnameLabel"].(string)
	lease := "null"
	if kind, _ := p.created["lease"].(string); kind != "" {
		lease = `{"kind":"` + strings.ToUpper(kind) + `","expiresAt":null,"lastSeenAt":"2026-11-29T10:00:00Z","device":"test"}`
	}
	ingress, domain := "INTERNAL", ".int.hsulab.net"
	if p.created["ingress"] == "WAN" {
		ingress, domain = "WAN", ".apps.hsulab.net"
	}
	status := `"status":"live","statusReason":null,`
	if p.waiting > 0 || p.ownerMismatch {
		status = `"status":"waiting_machine","statusReason":"service_not_public",`
	}
	policy := `"accessPolicy":{"mode":"SIGN_IN","members":{"enabled":true,"rolesOnly":false},"externals":{"enabled":false}},`
	if p.created["access"] == "PUBLIC" {
		policy = `"accessPolicy":{"mode":"PUBLIC","members":{"enabled":true,"rolesOnly":false},"externals":{"enabled":false}},`
	}
	return `{` + status + policy + `"access":"SSO","accessRoles":[],"applicationId":"6a7d0b8e-6f6e-4b8a-9b63-0f0c2b8f6a12","category":"","directoryRoles":[],
		"enabled":true,"hostname":"` + label + domain + `","hostnameLabel":"` + label + `","id":"` + fakeRouteID + `",
		"ingress":"` + ingress + `","listed":false,"name":"` + label + `","revision":1,"rules":[],"sourceAllowlist":[],"tokenHeader":null,"lease":` + lease + `,
		"updatedAt":"2026-11-28T00:00:00Z","upstream":{"host":"10.1.2.3","port":8080,"scheme":"http","insecure":false}}`
}

func (p *fakePortal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.URL.Path == "/.well-known/hsulab-gateway-keys.json" && p.jwks != "" {
		_, _ = io.WriteString(w, p.jwks)
		return
	}
	if r.Header.Get("Authorization") != "Bearer portal-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == basePath:
		routes := "[]"
		if p.created != nil && !p.deleted && !p.gone {
			routes = "[" + p.routeJSON() + "]"
		}
		_, _ = io.WriteString(w, `{"allowAnyUpstream":false,"configured":true,"gateways":[{"agentId":"g","appliedVersion":4,"certificateNotAfter":null,"lastError":null,"lastSeenAt":"2026-11-28T00:00:00Z","online":true}],"internalSuffix":"int.hsulab.net",
			"networks":[{"cidr":"`+p.network+`","id":"6a7d0b8e-6f6e-4b8a-9b63-0f0c2b8f6a11","label":"lab","routes":0}],
			"roles":[],"routes":`+routes+`,
			"sync":{"cursor":"c1","configVersion":4,"configAt":"2026-11-28T00:00:00Z","generation":1,"agents":[],"notServed":[]},
			"suffix":"apps.hsulab.net","wanAddress":null,"wanConfigured":`+strconv.FormatBool(p.wan)+`}`)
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
		p.created, p.deleted = body, false
		p.creates++
		route := p.routeJSON()
		_, _ = io.WriteString(w, route[:len(route)-1]+`,"receipt":{"revision":1,"configVersion":5,"generation":1}}`)
	case r.Method == http.MethodPost && r.URL.Path == basePath+"/"+fakeRouteID+"/heartbeat":
		p.heartbeats++
		switch {
		case p.failBeats > 0:
			p.failBeats--
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":"unavailable"}`)
		case p.gone || p.deleted:
			w.WriteHeader(http.StatusGone)
			_, _ = io.WriteString(w, `{"error":"route_deleted","reason":"deleted"}`)
		default:
			_, _ = io.WriteString(w, `{"kind":"TEMPORARY","expiresAt":"2026-11-29T10:02:00Z","lastSeenAt":"2026-11-29T10:00:00Z","device":"test"}`)
		}
	case r.Method == http.MethodPost && r.URL.Path == basePath+"/"+fakeRouteID+"/delete":
		if p.deleted || p.gone {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"not_found"}`)
			return
		}
		p.deleted = true
		_, _ = io.WriteString(w, `{"ok":true,"gatewayVersion":6,"removalPending":false}`)
	case r.Method == http.MethodGet && r.URL.Path == basePath+"/sync":
		p.syncs++
		code := ""
		switch {
		case p.ownerMismatch:
			code = "machine_owner_required"
		case p.waiting > 0:
			p.waiting--
			code = "service_not_public"
		}
		notServed, version := "[]", 6
		if code != "" {
			notServed, version = `[{"routeId":"`+fakeRouteID+`","code":"`+code+`"}]`, 5
		}
		if r.URL.Query().Get("since") == "c"+strconv.Itoa(p.syncs-1) && code != "" && p.syncs%2 == 0 {
			w.WriteHeader(http.StatusNoContent) // the long poll saw nothing change
			return
		}
		_, _ = io.WriteString(w, `{"cursor":"c`+strconv.Itoa(p.syncs)+`","configVersion":`+strconv.Itoa(version)+`,"configAt":null,"generation":1,"agents":[],"notServed":`+notServed+`}`)
	case r.Method == http.MethodPost && r.URL.Path == basePath+"/publish":
		p.publishes++
		_, _ = io.WriteString(w, `{"routes":1,"version":5}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"not_found"}`)
	}
}

// syncBuffer is a stderr that tests can read while the command still writes to it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// fastLease makes heartbeats and port checks run in milliseconds.
func fastLease(t *testing.T) {
	t.Helper()
	saved := []time.Duration{temporaryHeartbeat, serviceHeartbeat, portCheck}
	temporaryHeartbeat, serviceHeartbeat, portCheck = 20*time.Millisecond, 20*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { temporaryHeartbeat, serviceHeartbeat, portCheck = saved[0], saved[1], saved[2] })
}

// started runs a long-running command in the background with a readable stderr.
type started struct {
	stderr *syncBuffer
	cancel context.CancelFunc
	done   chan *clierr.Error
}

func start(env *cmdtest.Env, args ...string) *started {
	s := &started{stderr: &syncBuffer{}, done: make(chan *clierr.Error, 1)}
	env.Factory.IOStreams.ErrOut = s.stderr
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	go func() { s.done <- env.RunContext(ctx, newExposeCmd, args...) }()
	return s
}

func (s *started) wait(t *testing.T) *clierr.Error {
	t.Helper()
	select {
	case err := <-s.done:
		return err
	case <-time.After(30 * time.Second):
		t.Fatalf("command did not finish; stderr:\n%s", s.stderr)
		return nil
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	// Generous: on Windows a connection to a closed port takes about a second to be refused.
	deadline := time.Now().Add(20 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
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

func accept(l net.Listener) {
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
}

func TestExposeChecksCreatesAndPublishes(t *testing.T) {
	fastLease(t)
	listener, cidr := localListener(t)
	defer func() { _ = listener.Close() }()
	accept(listener)
	port := listener.Addr().(*net.TCPAddr).Port
	portal := &fakePortal{network: cidr, probeOK: true, taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	run := start(env, "--via", "direct", strconv.Itoa(port), "--access", "roles", "--role", "member", "--rule", "/api:GET,POST=token")
	eventually(t, "a heartbeat", func() bool { _, _, beats, _ := portal.state(); return beats > 0 })
	run.cancel()
	if err := run.wait(t); err != nil {
		t.Fatalf("expose failed: %v\n%s", err, run.stderr)
	}
	assertApplied(t, portal, env.Out.Bytes())
	label, _ := portal.created["hostnameLabel"].(string)
	if parts := strings.Split(label, "-"); len(parts) != 2 || len(parts[1]) != 8 {
		t.Fatalf("generated label %q is not <word>-<8 hex>", label)
	}
	if portal.created["access"] != "SSO_ROLES" || portal.created["ingress"] != "INTERNAL" {
		t.Fatalf("unexpected access settings: %v", portal.created)
	}
	if portal.created["zone"] != "MEMBER" {
		t.Fatalf("expose is the caller's own service, said outright: %v", portal.created["zone"])
	}
	if portal.created["lease"] != "temporary" || portal.created["leaseDevice"] == "" {
		t.Fatalf("a temporary lease with the device name must be requested: %v", portal.created)
	}
	rules, _ := portal.created["rules"].([]any)
	if len(rules) != 1 || rules[0].(map[string]any)["mode"] != "TOKEN" {
		t.Fatalf("rules not sent: %v", portal.created["rules"])
	}
	var result map[string]any
	if err := json.Unmarshal(env.Out.Bytes(), &result); err != nil || result["url"] == nil || result["lease"] != "temporary" || result["hostnameGenerated"] != true {
		t.Fatalf("machine output: %s", env.Out)
	}
	if !portal.deleted {
		t.Fatal("stopping must delete the temporary route")
	}
}

func TestExposeRefusesWhenGatewayCannotReach(t *testing.T) {
	listener, cidr := localListener(t)
	defer func() { _ = listener.Close() }()
	portal := &fakePortal{network: cidr, probeOK: false, taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	err := env.Run(newExposeCmd, "--via", "direct", strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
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
	err := env.Run(newExposeCmd, "--via", "direct", "8080")
	if err == nil || err.Code != "not_reachable_network" {
		t.Fatalf("want not_reachable_network, got %v", err)
	}
}

func TestExposeExplicitLabelConflict(t *testing.T) {
	fastLease(t)
	portal := &fakePortal{network: "10.1.2.0/24", probeOK: true, taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	run := start(env, "8080", "--host", "10.1.2.3", "--subdomain", "notebook", "--no-publish")
	// Not just created: canceled while the create request is in flight, the reply would be lost.
	eventually(t, "the route", func() bool { return strings.Contains(run.stderr.String(), "Press Ctrl-C") })
	run.cancel()
	if err := run.wait(t); err != nil {
		t.Fatal(err)
	}
	portal.taken["notebook"] = true
	if err := env.Run(newExposeCmd, "8080", "--host", "10.1.2.3", "--subdomain", "notebook"); err == nil || err.Code != "hostname_exists" || err.Exit != clierr.ExitConflict {
		t.Fatalf("explicit taken label must fail with hostname_exists, got %v", err)
	}
}

// Nothing listens yet: the route is created anyway, and the command reports when the service
// comes up and goes away.
func TestExposeWaitsForTheService(t *testing.T) {
	fastLease(t)
	listener, cidr := localListener(t)
	addr := listener.Addr().(*net.TCPAddr)
	_ = listener.Close()
	portal := &fakePortal{network: cidr, probeOK: true, taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	run := start(env, "--via", "direct", strconv.Itoa(addr.Port), "--subdomain", "later")
	eventually(t, "the waiting message", func() bool { return strings.Contains(run.stderr.String(), "Waiting for "+addr.String()) })
	if _, creates, _, _ := portal.state(); creates != 1 {
		t.Fatal("the route must exist while waiting")
	}
	up, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr.String())
	if err != nil {
		t.Skipf("could not listen on %s again: %v", addr, err)
	}
	accept(up)
	eventually(t, "the service to come up", func() bool { return strings.Contains(run.stderr.String(), "Service is up on "+addr.String()) })
	_ = up.Close()
	eventually(t, "the service to go away", func() bool { return strings.Contains(run.stderr.String(), "stopped answering") })
	run.cancel()
	if err := run.wait(t); err != nil {
		t.Fatalf("stop: %v", err)
	}
}

// Deleted on the web: the next heartbeat says so, the command exits 7 and never re-creates.
func TestExposeStopsWhenDeletedOnTheWeb(t *testing.T) {
	fastLease(t)
	listener, cidr := localListener(t)
	defer func() { _ = listener.Close() }()
	accept(listener)
	portal := &fakePortal{network: cidr, probeOK: true, taken: map[string]bool{}, failBeats: 1}
	env := cmdtest.New(t, portal, nil)
	run := start(env, "--via", "direct", strconv.Itoa(listener.Addr().(*net.TCPAddr).Port), "--subdomain", "gone")
	eventually(t, "heartbeats", func() bool { _, _, beats, _ := portal.state(); return beats >= 2 })
	portal.mu.Lock()
	portal.gone = true
	portal.mu.Unlock()
	err := run.wait(t)
	if err == nil || err.Code != "route_deleted" || err.Exit != clierr.ExitNotFound {
		t.Fatalf("want route_deleted (exit 7), got %v", err)
	}
	if !strings.Contains(run.stderr.String(), "deleted on the web") {
		t.Fatalf("stderr must say the route was deleted on the web:\n%s", run.stderr)
	}
	if !strings.Contains(run.stderr.String(), "retrying") {
		t.Fatalf("a failed heartbeat must be retried, not fatal:\n%s", run.stderr)
	}
	if _, creates, _, deleted := portal.state(); creates != 1 || deleted {
		t.Fatalf("a route deleted elsewhere is neither re-created nor deleted again (creates=%d)", creates)
	}
	if records, _ := loadRecords(); len(records) != 0 {
		t.Fatalf("the local record must go with the exposure: %+v", records)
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

// assertApplied checks that expose reported the change as live from its receipt, without publishing.
func assertApplied(t *testing.T, p *fakePortal, out []byte) {
	t.Helper()
	var result struct {
		Published *publishOutcome `json:"published"`
	}
	if err := json.Unmarshal(out, &result); err != nil || result.Published == nil || !result.Published.Done || result.Published.Version != 5 {
		t.Fatalf("the change must be reported live as configuration v5: %s", out)
	}
	if p.publishes != 0 {
		t.Fatalf("expose must not call the deprecated publish endpoint (%d calls)", p.publishes)
	}
}
