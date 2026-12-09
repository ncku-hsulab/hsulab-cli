package whoami

import (
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// IdentityHeader is the gateway's signed identity.
const IdentityHeader = "X-Hsulab-Identity"

// Identity is who the visitor is, from the verified signature when there is one, otherwise from
// the gateway's plain headers.
type Identity struct {
	Subject  string   `json:"sub,omitempty"`
	Username string   `json:"username,omitempty"`
	Name     string   `json:"name,omitempty"`
	Email    string   `json:"email,omitempty"`
	Roles    []string `json:"roles"`
	Picture  string   `json:"picture,omitempty"`
	// Source is "signature" or "headers"; empty when the gateway sent nothing.
	Source string `json:"source,omitempty"`
}

// Signature is what became of X-HsuLab-Identity.
type Signature struct {
	// Status is "verified", "failed" or "absent".
	Status    string   `json:"status"`
	Algorithm string   `json:"alg,omitempty"`
	KeyID     string   `json:"kid,omitempty"`
	Failure   *Failure `json:"failure,omitempty"`
	Claims    *Claims  `json:"claims,omitempty"`
	ExpiresAt string   `json:"expiresAt,omitempty"`
}

// HeaderValue is one identity-related request header as received.
type HeaderValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Report is the answer of GET /api/whoami.
type Report struct {
	Host       string        `json:"host"`
	Identity   Identity      `json:"identity"`
	Signature  Signature     `json:"signature"`
	Headers    []HeaderValue `json:"headers"`
	ReceivedAt string        `json:"receivedAt"`
}

// Server answers every path with the page, and /api/whoami with JSON.
type Server struct {
	Verifier *Verifier

	mu       sync.RWMutex
	audience string
}

// SetAudience sets the route host name signatures must be issued for.
func (s *Server) SetAudience(host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audience = host
}

func (s *Server) expected(r *http.Request) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.audience != "" {
		return s.audience
	}
	return hostOnly(r.Host)
}

func hostOnly(host string) string {
	if i := strings.LastIndex(host, ":"); i > 0 && !strings.Contains(host[i:], "]") {
		return host[:i]
	}
	return host
}

// Inspect builds the report for one request.
func (s *Server) Inspect(r *http.Request) Report {
	report := Report{Host: hostOnly(r.Host), ReceivedAt: time.Now().UTC().Format(time.RFC3339), Identity: Identity{Roles: []string{}}}
	for name, values := range r.Header {
		lower := strings.ToLower(name)
		if !strings.HasPrefix(lower, "x-auth-request-") && !strings.HasPrefix(lower, "x-hsulab-") &&
			!strings.HasPrefix(lower, "x-forwarded-") && lower != "x-real-ip" {
			continue
		}
		for _, value := range values {
			report.Headers = append(report.Headers, HeaderValue{Name: lower, Value: value})
		}
	}
	sort.Slice(report.Headers, func(i, j int) bool { return report.Headers[i].Name < report.Headers[j].Name })

	plain := headerIdentity(r.Header)
	if plain.Username != "" || plain.Email != "" {
		report.Identity = plain
	}
	token := r.Header.Get(IdentityHeader)
	if token == "" {
		report.Signature.Status = "absent"
		return report
	}
	claims, header, err := s.Verifier.Verify(r.Context(), token, s.expected(r))
	if header != nil {
		report.Signature.Algorithm, report.Signature.KeyID = header.Alg, header.Kid
	}
	report.Signature.Claims = claims
	if claims != nil && claims.Expires > 0 {
		report.Signature.ExpiresAt = time.Unix(claims.Expires, 0).UTC().Format(time.RFC3339)
	}
	if err != nil {
		report.Signature.Status = "failed"
		var f *Failure
		if errors.As(err, &f) {
			report.Signature.Failure = f
		} else {
			report.Signature.Failure = fail("error", err.Error())
		}
		return report
	}
	report.Signature.Status = "verified"
	roles := claims.Roles
	if roles == nil {
		roles = []string{}
	}
	report.Identity = Identity{
		Subject: claims.Subject, Username: claims.PreferredUsername, Name: claims.Name, Email: claims.Email,
		Roles: roles, Picture: claims.Picture, Source: "signature",
	}
	return report
}

// headerIdentity reads the plain x-auth-request-* headers.
func headerIdentity(h http.Header) Identity {
	name := h.Get("X-Auth-Request-Name")
	if decoded, err := url.PathUnescape(name); err == nil {
		name = decoded
	}
	username := h.Get("X-Auth-Request-Preferred-Username")
	if username == "" {
		username = h.Get("X-Auth-Request-User")
	}
	roles := []string{}
	for _, role := range strings.Split(h.Get("X-Auth-Request-Groups"), ",") {
		if role = strings.TrimSpace(role); role != "" {
			roles = append(roles, role)
		}
	}
	return Identity{
		Subject: h.Get("X-Auth-Request-User"), Username: username, Name: name, Email: h.Get("X-Auth-Request-Email"),
		Roles: roles, Picture: h.Get("X-Auth-Request-Picture"), Source: "headers",
	}
}

// ServeHTTP serves the page and the JSON endpoint.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	report := s.Inspect(r)
	if r.URL.Path == "/api/whoami" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src https: data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_ = page.Execute(w, view(report))
}

type pageView struct {
	Report
	Initial      string
	ShowPicture  bool
	SignedIn     bool
	RolesText    string
	SourceText   string
	ShortHeaders []HeaderValue
}

func view(r Report) pageView {
	v := pageView{Report: r, SignedIn: r.Identity.Username != "" || r.Identity.Email != ""}
	display := r.Identity.Name
	if display == "" {
		display = r.Identity.Username
	}
	if display != "" {
		v.Initial = strings.ToUpper(string([]rune(display)[0:1]))
	}
	v.ShowPicture = strings.HasPrefix(r.Identity.Picture, "https://") || strings.HasPrefix(r.Identity.Picture, "data:image/")
	v.RolesText = strings.Join(r.Identity.Roles, "、")
	switch r.Identity.Source {
	case "signature":
		v.SourceText = "來自已驗證的簽章"
	case "headers":
		v.SourceText = "來自閘道的一般標頭（未經簽章確認）"
	}
	for _, h := range r.Headers {
		value := h.Value
		if len(value) > 96 {
			value = value[:48] + "…" + value[len(value)-16:]
		}
		v.ShortHeaders = append(v.ShortHeaders, HeaderValue{Name: h.Name, Value: value})
	}
	return v
}

var page = template.Must(template.New("whoami").Parse(`<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>HsuLab 測試服務 · 你是誰</title>
<style>
:root{--moss:#213c2e;--paper:#f6f5f0;--lime:#cdf04f;--ink:#1d2420;--muted:#5f6b63;--line:rgba(33,60,46,.12);--bad:#b3261e;--ok:#2f6b3a}
@media (prefers-color-scheme:dark){:root{--paper:#141b17;--ink:#e9ece6;--muted:#a3ada6;--line:rgba(233,236,230,.14);--moss:#cdf04f;--bad:#ff8a80;--ok:#cdf04f}}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang TC","Noto Sans TC","Microsoft JhengHei",sans-serif}
main{max-width:44rem;margin:0 auto;padding:3rem 1rem 4rem}
.eyebrow{display:inline-block;font-size:.8rem;font-weight:600;letter-spacing:.04em;background:var(--lime);color:#213c2e;padding:.15rem .6rem;border-radius:999px}
h1{font-size:1.9rem;line-height:1.25;margin:.8rem 0 .3rem;color:var(--moss)}
.lead{color:var(--muted);margin:0 0 2rem}
.who{display:flex;gap:1rem;align-items:center;margin-bottom:2rem}
.avatar{width:4rem;height:4rem;border-radius:50%;flex:none;object-fit:cover;background:var(--moss);color:var(--lime);display:grid;place-items:center;font-size:1.6rem;font-weight:700}
.who strong{display:block;font-size:1.3rem}
.who span{color:var(--muted)}
h2{font-size:1rem;margin:2rem 0 .6rem;color:var(--moss)}
dl{display:grid;grid-template-columns:7rem 1fr;gap:.35rem 1rem;margin:0}
dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
.sig{display:flex;gap:.6rem;align-items:baseline;font-weight:600}
.sig.ok{color:var(--ok)}.sig.bad{color:var(--bad)}.sig.none{color:var(--muted)}
.note{color:var(--muted);font-size:.9rem;margin:.3rem 0 0}
table{width:100%;border-collapse:collapse;font-size:.9rem}
td{padding:.4rem 0;border-top:1px solid var(--line);vertical-align:top}
td:first-child{white-space:nowrap;padding-right:1rem;color:var(--muted)}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.85em;overflow-wrap:anywhere}
footer{margin-top:3rem;color:var(--muted);font-size:.85rem}
</style>
</head>
<body>
<main>
<span class="eyebrow">hsulab service --test</span>
<h1>{{if .SignedIn}}你好，{{if .Identity.Name}}{{.Identity.Name}}{{else}}{{.Identity.Username}}{{end}}{{else}}閘道沒有傳來身分{{end}}</h1>
<p class="lead">這是從你的電腦經 HsuLab 閘道轉送的測試頁，顯示服務實際收到的身分資訊。</p>

{{if .SignedIn}}
<section class="who" aria-label="目前登入的身分">
{{if .ShowPicture}}<img class="avatar" src="{{.Identity.Picture}}" alt="" referrerpolicy="no-referrer">{{else}}<div class="avatar" aria-hidden="true">{{.Initial}}</div>{{end}}
<div><strong>{{if .Identity.Name}}{{.Identity.Name}}{{else}}{{.Identity.Username}}{{end}}</strong><span>{{.Identity.Username}}</span></div>
</section>
<dl>
<dt>使用者名稱</dt><dd>{{.Identity.Username}}</dd>
<dt>Email</dt><dd>{{if .Identity.Email}}{{.Identity.Email}}{{else}}—{{end}}</dd>
<dt>角色</dt><dd>{{if .RolesText}}{{.RolesText}}{{else}}沒有角色{{end}}</dd>
{{if .Identity.Subject}}<dt>使用者 ID</dt><dd><code>{{.Identity.Subject}}</code></dd>{{end}}
<dt>資料來源</dt><dd>{{.SourceText}}</dd>
</dl>
{{else}}
<p>這個路由可能設為公開（不需登入），或閘道尚未加上身分標頭。</p>
{{end}}

<h2>身分簽章 X-HsuLab-Identity</h2>
{{if eq .Signature.Status "verified"}}
<p class="sig ok"><span aria-hidden="true">✓</span>簽章驗證通過</p>
<p class="note">以 Portal 公布的金鑰 <code>{{.Signature.KeyID}}</code>（{{.Signature.Algorithm}}）驗證；對象為 {{.Host}}，到期 {{.Signature.ExpiresAt}}。</p>
{{else if eq .Signature.Status "failed"}}
<p class="sig bad"><span aria-hidden="true">✗</span>簽章驗證失敗：{{.Signature.Failure.Message}}</p>
<p class="note">代碼 <code>{{.Signature.Failure.Code}}</code>{{if .Signature.KeyID}}，金鑰 <code>{{.Signature.KeyID}}</code>{{end}}。服務不應信任這個請求的身分。</p>
{{else}}
<p class="sig none"><span aria-hidden="true">–</span>尚未提供簽章</p>
<p class="note">閘道沒有送出 X-HsuLab-Identity；Portal 更新後會自動出現。</p>
{{end}}

<h2>收到的身分相關標頭</h2>
{{if .ShortHeaders}}
<table><tbody>
{{range .ShortHeaders}}<tr><td>{{.Name}}</td><td><code>{{.Value}}</code></td></tr>
{{end}}</tbody></table>
{{else}}<p class="note">沒有收到 x-auth-request-*、x-hsulab-* 或 x-forwarded-* 標頭。</p>{{end}}

<footer>JSON：<code>GET /api/whoami</code>　·　在終端機按 Ctrl-C 即停止並刪除這個路由。</footer>
</main>
</body>
</html>
`))
