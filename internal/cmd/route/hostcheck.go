package route

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
	"github.com/ncku-hsulab/hsulab-cli/internal/whoami"
)

// The gateway passes the visitor's Host (the public hostname) to the service. Development servers and frameworks
// with a host allowlist refuse it, although the same service answers on localhost. The check asks the local
// service the way the gateway will, and names the setting to change. It never changes the project.

// warning is a problem that does not stop publishing. Codes are stable; message follows the user's language.
type warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Fix     string `json:"fix"`
	Docs    string `json:"docs,omitempty"`
}

// Outcomes of the host check, as the JSON output names them.
const (
	hostCheckOK      = "ok"
	hostCheckRefused = "not_allowed"
	hostCheckUnknown = "unknown" // no answer in time, or both hosts are refused
	hostCheckNotRun  = "not_run" // nothing listens yet, or the service is not on this computer
)

// hostCheckTimeout bounds each of the at most two requests. A development server may compile on the first one.
var hostCheckTimeout = 5 * time.Second

// hostCheckBody is how much of an answer is read to recognize the framework.
const hostCheckBody = 64 << 10

// localService is a service on this computer, as the gateway or hsulabd reaches it.
type localService struct {
	scheme string
	host   netip.Addr
	port   int
}

type hostAnswer struct {
	status int
	header http.Header
	body   string
}

// checkHost asks the service for / as the gateway does and, when that is refused, as localhost.
func checkHost(ctx context.Context, s localService, public string) (string, []warning) {
	if public == "" {
		return hostCheckNotRun, nil
	}
	asPublic, err := s.get(ctx, public, true)
	if err != nil {
		return hostCheckUnknown, nil
	}
	fw := refusedBy(asPublic)
	if fw == nil && !refusal(asPublic.status) {
		return hostCheckOK, devOrigins(asPublic, public)
	}
	asLocal, err := s.get(ctx, net.JoinHostPort("localhost", strconv.Itoa(s.port)), false)
	if err != nil {
		asLocal = &hostAnswer{}
	}
	if fw == nil {
		// The same refusal for localhost is not about the host (the page may need a password, for example).
		if err != nil || refusal(asLocal.status) {
			return hostCheckUnknown, nil
		}
		fw = &unknownFramework
		if isJupyter(asPublic, asLocal) {
			fw = &jupyter
		}
	}
	return hostCheckRefused, []warning{fw.refine(asLocal).warn(public)}
}

func (s localService) get(ctx context.Context, host string, forwarded bool) (*hostAnswer, error) {
	ctx, cancel := context.WithTimeout(ctx, hostCheckTimeout)
	defer cancel()
	target := url.URL{Scheme: s.scheme, Host: net.JoinHostPort(s.host.String(), strconv.Itoa(s.port)), Path: "/"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Host = host
	req.Header.Set("Accept", "text/html,*/*;q=0.8")
	req.Header.Set("User-Agent", "hsulab-host-check")
	if forwarded {
		req.Header.Set("X-Forwarded-Host", host)
		req.Header.Set("X-Forwarded-Proto", "https")
	}
	client := &http.Client{
		// A proxy from the environment has no business here, and one connection is enough.
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // this computer's own service; the answer is only looked at for a host refusal
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	// A page that streams slowly is judged by what arrived.
	body, _ := io.ReadAll(io.LimitReader(res.Body, hostCheckBody))
	return &hostAnswer{status: res.StatusCode, header: res.Header, body: string(body)}, nil
}

// refusal reports the statuses that a host check answers with.
func refusal(status int) bool {
	return status == http.StatusBadRequest || status == http.StatusForbidden || status == http.StatusMisdirectedRequest
}

// framework is a server that checks hosts: its name, the setting to change (%s is the public hostname) and its
// documentation.
type framework struct {
	name string
	fix  string
	docs string
}

var (
	vite = framework{
		"Vite", `vite.config: server: { allowedHosts: ["%[1]s"] }. If live reload then fails: server.ws: { protocol: "wss", clientPort: 443 } (server.hmr in older versions)`,
		"https://vite.dev/config/server-options.html#server-allowedhosts",
	}
	vitePreview = framework{"Vite preview", `vite.config: preview: { allowedHosts: ["%[1]s"] }`, "https://vite.dev/config/preview-options.html#preview-allowedhosts"}
	astro       = framework{"Astro", `astro.config: server: { allowedHosts: ["%[1]s"] }`, "https://docs.astro.build/en/reference/configuration-reference/#serverallowedhosts"}
	nuxt        = framework{"Nuxt", `nuxt.config: vite: { server: { allowedHosts: ["%[1]s"] } }`, "https://nuxt.com/docs/4.x/api/nuxt-config#vite"}
	angular     = framework{"Angular", `angular.json, options of the serve target: "allowedHosts": ["%[1]s"]`, "https://angular.dev/tools/cli/serve"}
	webpack     = framework{"webpack-dev-server", `webpack.config.js (vue.config.js with Vue CLI): devServer: { allowedHosts: ["%[1]s"] }`, "https://webpack.js.org/configuration/dev-server/#devserverallowedhosts"}
	cra         = framework{
		"Create React App", `move "proxy" from package.json to src/setupProxy.js: the host check is on only while package.json has "proxy"`,
		"https://create-react-app.dev/docs/proxying-api-requests-in-development/#configuring-the-proxy-manually",
	}
	django = framework{
		"Django", `settings.py: add "%[1]s" to ALLOWED_HOSTS and "https://%[1]s" to CSRF_TRUSTED_ORIGINS (forms fail without it)`,
		"https://docs.djangoproject.com/en/stable/ref/settings/#allowed-hosts",
	}
	rails     = framework{"Rails", `config/environments/development.rb: config.hosts << "%[1]s"`, "https://guides.rubyonrails.org/configuring.html#actiondispatch-hostauthorization"}
	flask     = framework{"Flask (Werkzeug)", `add "%[1]s" to the TRUSTED_HOSTS setting`, "https://flask.palletsprojects.com/en/stable/config/#TRUSTED_HOSTS"}
	starlette = framework{"FastAPI or Starlette", `TrustedHostMiddleware: add "%[1]s" to allowed_hosts`, "https://www.starlette.io/middleware/#trustedhostmiddleware"}
	jupyter   = framework{
		"Jupyter", `start it with --ServerApp.allow_remote_access=True (keep its token or password)`,
		"https://jupyter-server.readthedocs.io/en/latest/other/full-config.html",
	}
	unknownFramework framework
)

var (
	djangoBadRequest = regexp.MustCompile(`<h1>Bad Request \(400\)</h1>`)
	untrustedHost    = regexp.MustCompile(`Host \S+ is not trusted\.`)
	nuxtPage         = regexp.MustCompile(`id="__nuxt"|/_nuxt/`)
	astroPage        = regexp.MustCompile(`content="Astro v|<astro-|/astro/(dist|runtime)/`)
	nextDevPage      = regexp.MustCompile(`/_next/static/(development/|chunks/(main-app|main|webpack)\.js\?v=|chunks/[^"' ]*(turbopack|hmr-client))`)
)

// refusedBy recognizes an answer that says itself that the host is not allowed; nil when it does not.
func refusedBy(a *hostAnswer) *framework {
	body := strings.TrimSpace(a.body)
	switch {
	case strings.Contains(body, "Blocked request. This host (") && strings.Contains(body, "angular.json"):
		return &angular
	case strings.Contains(body, "Blocked request. This host (") && strings.Contains(body, "preview.allowedHosts"):
		return &vitePreview
	case strings.Contains(body, "Blocked request. This host ("):
		return &vite
	case body == "Invalid Host header": // version 4 answers 200, version 5 answers 403
		return &webpack
	case body == "Invalid host header":
		return &starlette
	case !refusal(a.status):
		return nil
	case strings.Contains(body, "DisallowedHost"), djangoBadRequest.MatchString(body):
		return &django
	case strings.Contains(body, "Blocked host") && strings.Contains(body, "config.hosts"):
		return &rails
	case untrustedHost.MatchString(body):
		return &flask
	}
	return nil
}

// refine uses the page that localhost gets to name the framework around a bundler.
func (fw *framework) refine(local *hostAnswer) *framework {
	switch {
	case fw == &vite && nuxtPage.MatchString(local.body):
		return &nuxt
	case fw == &vite && astroPage.MatchString(local.body):
		return &astro
	case fw == &webpack && strings.Contains(local.body, "You need to enable JavaScript to run this app."):
		return &cra
	}
	return fw
}

func isJupyter(refused, local *hostAnswer) bool {
	return strings.HasPrefix(refused.header.Get("Server"), "TornadoServer") &&
		(strings.Contains(strings.ToLower(refused.body), "jupyter") || strings.Contains(local.header.Get("Location"), "/tree") ||
			strings.Contains(local.header.Get("Location"), "/lab"))
}

func (fw *framework) warn(public string) warning {
	if fw == &unknownFramework {
		return warning{Code: "host_not_allowed", Message: msg.T("host_refused_unknown", public), Fix: msg.T("host_fix_unknown", public)}
	}
	return warning{Code: "host_not_allowed", Message: msg.T("host_refused", fw.name, public), Fix: strings.ReplaceAll(fw.fix, "%[1]s", public), Docs: fw.docs}
}

// devOrigins warns about Next.js in development: it serves the page to any host, and then refuses its
// development requests from an origin it does not know. A GET of the page cannot show whether it is configured.
func devOrigins(a *hostAnswer, public string) []warning {
	if !nextDevPage.MatchString(a.body) {
		return nil
	}
	return []warning{{
		Code: "dev_origin_unverified", Message: msg.T("dev_origin", public),
		Fix:  `next.config: allowedDevOrigins: ["` + public + `"]`,
		Docs: "https://nextjs.org/docs/app/api-reference/config/next-config-js/allowedDevOrigins",
	}}
}

// warningFields adds the warnings to a command's table.
func warningFields(t *output.Table, warnings []warning) {
	for _, w := range warnings {
		t.Field(msg.T("label_warning"), w.Message)
		t.Field(msg.T("label_fix"), w.Fix)
		if w.Docs != "" {
			t.Field(msg.T("label_docs"), w.Docs)
		}
	}
}

// sayWarnings reports warnings while a command keeps running.
func sayWarnings(say func(string, ...any), warnings []warning) {
	for _, w := range warnings {
		say("%s", msg.T("warning_line", w.Message, w.Fix))
	}
}

// checkRouteHost runs the host check for a route whose service this computer publishes. The local record says
// where the service is; for any other route there is nothing to ask here.
func checkRouteHost(ctx context.Context, r *portal.AppRoute) (string, []warning) {
	record, err := loadRecord(r.Id.String())
	if err != nil {
		return hostCheckNotRun, nil
	}
	upstream, err := netip.ParseAddrPort(record.Upstream)
	if err != nil {
		return hostCheckNotRun, nil
	}
	s := localService{scheme: "http", host: upstream.Addr(), port: int(upstream.Port())}
	if r.Upstream != nil && r.Upstream.Scheme == portal.AppRouteUpstreamSchemeHttps {
		s.scheme = "https"
	}
	return checkHost(ctx, s, r.Hostname)
}

// appSettings are the values an app needs to work behind its URL and to read who the visitor is.
type appSettings struct {
	Host           string `json:"host"`
	PublicURL      string `json:"publicUrl"`
	IdentityHeader string `json:"identityHeader"`
	JWKSURL        string `json:"jwksUrl"`
	Issuer         string `json:"issuer"`
	Audience       string `json:"audience"`
	// IdentityAvailable is true when every visitor signs in. With free access only a visitor who is already signed
	// in for this app arrives with an identity.
	IdentityAvailable bool `json:"identityAvailable"`
}

func (s service) appSettings(r portal.AppRoute) appSettings {
	issuer := strings.TrimSuffix(s.client.BaseURL, "/")
	return appSettings{
		Host: r.Hostname, PublicURL: routeURL(r), IdentityHeader: "X-HsuLab-Identity",
		JWKSURL: issuer + whoami.KeysPath, Issuer: issuer, Audience: r.Hostname,
		IdentityAvailable: r.AccessPolicy.Mode != portal.AppRouteAccessPolicyModePUBLIC,
	}
}
