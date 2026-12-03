package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type page struct {
	status int
	body   string
	header http.Header
}

// visit plays the browser at the loopback callback and returns what it showed.
func visit(target string) page {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	if err != nil {
		return page{}
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return page{}
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	return page{status: res.StatusCode, body: string(body), header: res.Header}
}

// loginWithCallback runs BrowserLogin; query builds the callback query from the request's
// state. It returns the login error and the page the browser saw.
func loginWithCallback(t *testing.T, request Request, tokenOK bool, query func(state string) string) (page, error) {
	t.Helper()
	server := ServerConfig{Issuer: "https://issuer.test", ClientID: "hsulab-cli", PortalResource: "portal"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !tokenOK {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"the sign-in approval is no longer valid"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "expires_in": 300, "refresh_token": "rt"})
	}))
	defer srv.Close()
	server.TokenEndpoint = srv.URL
	server.AuthorizationEndpoint = srv.URL + "/auth"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	seen := make(chan page, 1)
	_, err := BrowserLogin(ctx, srv.Client(), server, request, func(authorize string) {
		u, _ := url.Parse(authorize)
		q := u.Query()
		go func() { seen <- visit(q.Get("redirect_uri") + "?" + query(q.Get("state"))) }()
	})
	select {
	case got := <-seen:
		return got, err
	case <-ctx.Done():
		t.Fatal("the callback page never loaded")
	}
	return page{}, err
}

func assertSafePage(t *testing.T, got page) {
	t.Helper()
	if got.header.Get("Content-Security-Policy") != callbackCSP || got.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("headers: %v", got.header)
	}
	if !strings.HasPrefix(got.header.Get("Content-Type"), "text/html") {
		t.Fatalf("content type %q", got.header.Get("Content-Type"))
	}
	if strings.Contains(got.body, "<script") || strings.Contains(got.body, "src=") || strings.Contains(got.body, "https://") {
		t.Fatal("the callback page must not load or run anything")
	}
	for _, want := range []string{`<html lang="zh-Hant">`, "HSULAB", "prefers-reduced-motion", "width=device-width"} {
		if !strings.Contains(got.body, want) {
			t.Fatalf("page lacks %q", want)
		}
	}
}

func TestCallbackPageSignedIn(t *testing.T) {
	got, err := loginWithCallback(t, Request{DeviceName: "laptop"}, true, func(state string) string {
		return "code=c&state=" + url.QueryEscape(state)
	})
	if err != nil {
		t.Fatal(err)
	}
	assertSafePage(t, got)
	if got.status != http.StatusOK || !strings.Contains(got.body, "<mark>已登入 HsuLab CLI</mark>") || !strings.Contains(got.body, "可以關閉這個分頁，回到終端機。") {
		t.Fatalf("status %d body %s", got.status, got.body)
	}
}

func TestCallbackPageDenied(t *testing.T) {
	got, err := loginWithCallback(t, Request{DeviceName: "laptop"}, true, func(state string) string {
		return "error=access_denied&state=" + url.QueryEscape(state)
	})
	var oe *OAuthError
	if !errors.As(err, &oe) || oe.Code != "access_denied" {
		t.Fatalf("err = %v", err)
	}
	assertSafePage(t, got)
	if got.status != http.StatusOK || !strings.Contains(got.body, "已取消登入") || strings.Contains(got.body, "已登入 HsuLab CLI") {
		t.Fatalf("status %d body %s", got.status, got.body)
	}
}

func TestCallbackPageFailures(t *testing.T) {
	cases := []struct {
		name    string
		request Request
		tokenOK bool
		query   func(string) string
		want    []string
	}{
		{"forged state", Request{}, true, func(string) string { return "code=x&state=forged" }, []string{"這個回應不屬於目前的登入。", "<code>hsulab auth login</code>"}},
		{"escaped error", Request{}, true, func(state string) string {
			return "error=server_error&error_description=" + url.QueryEscape("<img src=x onerror=alert(1)>") + "&state=" + url.QueryEscape(state)
		}, []string{"server_error: &lt;img src=x onerror=alert(1)&gt;"}},
		{"refused code", Request{Reverify: true}, false, func(state string) string { return "code=c&state=" + url.QueryEscape(state) }, []string{"the sign-in approval is no longer valid", "<code>hsulab auth verify</code>"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := loginWithCallback(t, tc.request, tc.tokenOK, tc.query)
			if err == nil {
				t.Fatal("sign-in succeeded")
			}
			if got.status != http.StatusBadRequest || !strings.Contains(got.body, "登入未完成") {
				t.Fatalf("status %d body %s", got.status, got.body)
			}
			if strings.Contains(got.body, "<img") {
				t.Fatal("an echoed value was not escaped")
			}
			for _, want := range tc.want {
				if !strings.Contains(got.body, want) {
					t.Fatalf("page lacks %q:\n%s", want, got.body)
				}
			}
		})
	}
}

// TestCallbackContinuePage: a sign-in whose next step is in the Portal sends the same tab there, with a button too.
func TestCallbackContinuePage(t *testing.T) {
	var b strings.Builder
	target := "https://portal.hsulab.net/security/signing/link?key=sha256%3Aabc"
	if err := renderCallback(&b, callbackContinue, "hsulab auth login", target); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	if !strings.Contains(page, `content="1;url=https://portal.hsulab.net/security/signing/link?key=sha256%3Aabc"`) {
		t.Fatalf("no refresh to the Portal:\n%s", page)
	}
	if !strings.Contains(page, `<a class="btn" href="https://portal.hsulab.net/security/signing/link?key=sha256%3Aabc">`) {
		t.Fatalf("no continue button:\n%s", page)
	}
}
