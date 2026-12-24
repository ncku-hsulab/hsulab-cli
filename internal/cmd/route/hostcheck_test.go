package route

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

const publicHost = "notebook.ada.apps.hsulab.net"

// answers serves one answer to the public host and another to localhost.
type answers struct {
	status      int
	header      map[string]string
	public      string
	local       string
	localStatus int
	requests    atomic.Int32
	seen        http.Header
}

func (a *answers) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.requests.Add(1)
	status, body := a.status, a.public
	if strings.HasPrefix(r.Host, "localhost") {
		status, body = a.localStatus, a.local
	} else {
		a.seen = r.Header.Clone()
	}
	for k, v := range a.header {
		w.Header().Set(k, v)
	}
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func serve(t *testing.T, h http.Handler) localService {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().(*net.TCPAddr)
	return localService{scheme: "http", host: netip.MustParseAddr("127.0.0.1"), port: addr.Port}
}

// The refusal texts are those of the frameworks' sources (Vite's were also taken from a running 8.4.6).
func TestHostCheckNamesTheFramework(t *testing.T) {
	defer i18n.Set(i18n.English)()
	blocked := "Blocked request. This host (\"" + publicHost + "\") is not allowed.\nTo allow this host, add \"" + publicHost + "\" to `server.allowedHosts` in vite.config.js."
	for name, tc := range map[string]struct {
		answers *answers
		message string
		fix     string
	}{
		"vite":         {&answers{status: 403, public: blocked}, "Vite refuses", `server: { allowedHosts: ["` + publicHost + `"] }`},
		"vite preview": {&answers{status: 403, public: strings.Replace(blocked, "server.", "preview.", 1)}, "Vite preview", "preview: { allowedHosts:"},
		"nuxt":         {&answers{status: 403, public: blocked, local: `<div id="__nuxt"></div>`}, "Nuxt", "nuxt.config: vite: { server:"},
		"astro":        {&answers{status: 403, public: blocked, local: `<meta name="generator" content="Astro v5.4.0">`}, "Astro", "astro.config: server:"},
		"angular": {&answers{status: 403, public: `<h1>Blocked request. This host ("` + publicHost + `") is not allowed.</h1>
			<p>To allow this host, add it to <code>allowedHosts</code> under the <code>serve</code> target in <code>angular.json</code>.</p>`}, "Angular", "angular.json"},
		"webpack 5":  {&answers{status: 403, public: "Invalid Host header"}, "webpack-dev-server", "devServer: { allowedHosts:"},
		"webpack 4":  {&answers{status: 200, public: "Invalid Host header"}, "webpack-dev-server", "vue.config.js"},
		"cra":        {&answers{status: 200, public: "Invalid Host header", local: "<noscript>You need to enable JavaScript to run this app.</noscript>"}, "Create React App", "src/setupProxy.js"},
		"django dev": {&answers{status: 400, public: "<title>DisallowedHost at /</title>", local: "hi"}, "Django", `"https://` + publicHost + `" to CSRF_TRUSTED_ORIGINS`},
		"django":     {&answers{status: 400, public: "<title>Bad Request (400)</title><h1>Bad Request (400)</h1><p></p>"}, "Django", "ALLOWED_HOSTS"},
		"rails":      {&answers{status: 403, public: "<h1>Blocked hosts: " + publicHost + "</h1><pre>config.hosts &lt;&lt; \"" + publicHost + "\"</pre>"}, "Rails", `config.hosts << "` + publicHost + `"`},
		"flask":      {&answers{status: 400, public: "<h1>Bad Request</h1><p>Host &#39;" + publicHost + "&#39; is not trusted.</p>"}, "Flask", "TRUSTED_HOSTS"},
		"starlette":  {&answers{status: 400, public: "Invalid host header"}, "FastAPI", "TrustedHostMiddleware"},
		"jupyter": {&answers{
			status: 403, header: map[string]string{"Server": "TornadoServer/6.5"}, public: `<title>Jupyter Server</title><h1>403 : Forbidden</h1>`,
			localStatus: 302,
		}, "Jupyter", "--ServerApp.allow_remote_access=True"},
		"unknown": {&answers{status: 421, public: "nope", local: "hello"}, "answers on localhost", "accept the Host header " + publicHost},
	} {
		t.Run(name, func(t *testing.T) {
			outcome, found := checkHost(t.Context(), serve(t, tc.answers), publicHost)
			if outcome != hostCheckRefused || len(found) != 1 || found[0].Code != "host_not_allowed" {
				t.Fatalf("%s %+v", outcome, found)
			}
			if !strings.Contains(found[0].Message, tc.message) || !strings.Contains(found[0].Fix, tc.fix) || strings.Contains(found[0].Fix, "%") {
				t.Fatalf("%+v", found[0])
			}
			if (found[0].Docs == "") != (name == "unknown") {
				t.Fatalf("docs %q", found[0].Docs)
			}
			if tc.answers.requests.Load() != 2 {
				t.Fatalf("%d requests", tc.answers.requests.Load())
			}
			if tc.answers.seen.Get("X-Forwarded-Host") != publicHost || tc.answers.seen.Get("X-Forwarded-Proto") != "https" {
				t.Fatalf("the check must look like the gateway: %v", tc.answers.seen)
			}
		})
	}
}

func TestHostCheckStaysQuiet(t *testing.T) {
	for name, tc := range map[string]struct {
		answers *answers
		outcome string
	}{
		"accepted":                 {&answers{public: "hello"}, hostCheckOK},
		"redirect to a login page": {&answers{status: 302}, hostCheckOK},
		"missing page":             {&answers{status: 404}, hostCheckOK},
		"a login for everyone":     {&answers{status: 403, public: "log in", localStatus: 403, local: "log in"}, hostCheckUnknown},
		"text about a host error":  {&answers{public: "How to fix Invalid Host header"}, hostCheckOK},
	} {
		outcome, found := checkHost(t.Context(), serve(t, tc.answers), publicHost)
		if outcome != tc.outcome || len(found) != 0 {
			t.Errorf("%s: %s %+v", name, outcome, found)
		}
	}
}

func TestHostCheckNextDevelopmentServer(t *testing.T) {
	page := &answers{public: `<script src="/_next/static/chunks/main-app.js?v=1734"></script>`}
	outcome, found := checkHost(t.Context(), serve(t, page), publicHost)
	if outcome != hostCheckOK || len(found) != 1 || found[0].Code != "dev_origin_unverified" || !strings.Contains(found[0].Fix, "allowedDevOrigins") {
		t.Fatalf("%s %+v", outcome, found)
	}
	built := &answers{public: `<script src="/_next/static/chunks/main-app-0a1b2c3d.js"></script>`}
	if _, found := checkHost(t.Context(), serve(t, built), publicHost); len(found) != 0 {
		t.Fatalf("a production build: %+v", found)
	}
}

func TestHostCheckIsBounded(t *testing.T) {
	previous := hostCheckTimeout
	hostCheckTimeout = 50 * time.Millisecond
	defer func() { hostCheckTimeout = previous }()
	release := make(chan struct{})
	s := serve(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer close(release)
	began := time.Now()
	if outcome, found := checkHost(t.Context(), s, publicHost); outcome != hostCheckUnknown || found != nil {
		t.Fatalf("%s %+v", outcome, found)
	}
	if time.Since(began) > 2*time.Second {
		t.Fatal("the check must not hold up publishing")
	}
}

// refusing is a service that refuses every host but localhost, on an address that can be opened again.
func refusing(t *testing.T, address string) *http.Server {
	t.Helper()
	l, err := net.Listen("tcp", address) //nolint:noctx // a test listener
	if err != nil {
		t.Skipf("listen on %s: %v", address, err)
	}
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: &answers{status: 403, public: "Blocked request. This host (\"x\") is not allowed. `server.allowedHosts`"}}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

// The result carries the warning and the values an app needs; a restarted service is checked again.
func TestExposeReportsARefusedHost(t *testing.T) {
	fastLease(t)
	(&fakeMachine{enrolled: true}).install(t)
	first, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // a test listener
	if err != nil {
		t.Fatal(err)
	}
	address := first.Addr().String()
	port := strconv.Itoa(first.Addr().(*net.TCPAddr).Port)
	_ = first.Close()
	srv := refusing(t, address)
	portal := &fakePortal{network: "192.0.2.0/24", taken: map[string]bool{}, wan: true}
	env := cmdtest.New(t, portal, nil)
	run := start(env, port, "--subdomain", "blocked")
	eventually(t, "the route", func() bool { return strings.Contains(run.stderr.String(), "Press Ctrl-C") })
	_ = srv.Close()
	eventually(t, "the service to go away", func() bool { return strings.Contains(run.stderr.String(), "stopped answering") })
	refusing(t, address)
	eventually(t, "the second check", func() bool { return strings.Contains(run.stderr.String(), `allowedHosts: ["blocked.apps.hsulab.net"]`) })
	run.cancel()
	if err := run.wait(t); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Checks   struct{ HostCheck string }
		Warnings []map[string]string
		App      map[string]any
	}
	if err := json.Unmarshal(env.Out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Checks.HostCheck != "not_allowed" || len(result.Warnings) != 1 {
		t.Fatalf("%s", env.Out)
	}
	for _, key := range []string{"code", "message", "fix", "docs"} {
		if result.Warnings[0][key] == "" {
			t.Errorf("warning lacks %s: %v", key, result.Warnings[0])
		}
	}
	manager, err := env.Factory.Auth()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"host": "blocked.apps.hsulab.net", "publicUrl": "https://blocked.apps.hsulab.net", "identityHeader": "X-HsuLab-Identity",
		"jwksUrl": manager.Portal + "/.well-known/hsulab-gateway-keys.json", "issuer": manager.Portal, "audience": "blocked.apps.hsulab.net",
		"identityAvailable": true,
	}
	for key, value := range want {
		if result.App[key] != value {
			t.Errorf("app.%s = %v, want %v", key, result.App[key], value)
		}
	}
	if len(result.App) != len(want) {
		t.Errorf("app: %v", result.App)
	}
}
