package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeIssuer is a token endpoint that rotates refresh tokens and rejects reuse, like the Portal.
type fakeIssuer struct {
	mu        sync.Mutex
	current   string
	refreshes atomic.Int32
	revoked   bool
}

func (f *fakeIssuer) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("client_id") != "hsulab-cli" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_request"}`))
			return
		}
		if f.revoked || r.Form.Get("refresh_token") != f.current {
			// Reuse of a rotated token revokes the whole grant.
			f.revoked = true
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		n := f.refreshes.Add(1)
		f.current = "rt-" + string('a'+n)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at-" + r.Form.Get("resource") + "-" + string('a'+n),
			"token_type":   "Bearer", "expires_in": 300, "refresh_token": f.current,
		})
	})
}

func newTestManager(t *testing.T, issuer *fakeIssuer) (*Manager, ServerConfig) {
	t.Helper()
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	srv := httptest.NewServer(issuer.handler(t))
	t.Cleanup(srv.Close)
	store := &fileStore{path: filepath.Join(t.TempDir(), "credentials.json")}
	m, err := NewManager("https://portal.test", store, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	server := ServerConfig{ClientID: "hsulab-cli", TokenEndpoint: srv.URL, PortalResource: "portal", WebsiteResource: "site"}
	issuer.current = "rt-initial"
	if err := m.Save(context.Background(), server, &LoginResult{Token: &TokenResponse{AccessToken: "at-initial", ExpiresIn: 300, RefreshToken: "rt-initial"}}, "laptop"); err != nil {
		t.Fatal(err)
	}
	// Model a portal token obtained earlier.
	creds, _ := m.Credentials()
	creds.Access = map[string]AccessToken{}
	creds.Access["portal"] = AccessToken{Token: "at-initial", Expiry: time.Now().Add(5 * time.Minute)}
	if err := store.Save(creds); err != nil {
		t.Fatal(err)
	}
	return m, server
}

func TestTokenUsesCacheThenRefreshesPerResource(t *testing.T) {
	issuer := &fakeIssuer{}
	m, _ := newTestManager(t, issuer)
	ctx := context.Background()
	if tok, err := m.Token(ctx, "portal", ""); err != nil || tok != "at-initial" {
		t.Fatalf("cached token: %q %v", tok, err)
	}
	site, err := m.Token(ctx, "site", "")
	if err != nil || site != "at-site-b" {
		t.Fatalf("site token: %q %v", site, err)
	}
	creds, _ := m.Credentials()
	if creds.RefreshToken != "rt-b" {
		t.Fatalf("rotated refresh token not stored: %q", creds.RefreshToken)
	}
	if got, _ := m.Token(ctx, "site", ""); got != site || issuer.refreshes.Load() != 1 {
		t.Fatalf("second call should use the cache, refreshes=%d", issuer.refreshes.Load())
	}
}

func TestRejectedTokenIsReplaced(t *testing.T) {
	issuer := &fakeIssuer{}
	m, _ := newTestManager(t, issuer)
	tok, err := m.Token(context.Background(), "portal", "at-initial")
	if err != nil || tok == "at-initial" {
		t.Fatalf("expected a fresh token, got %q %v", tok, err)
	}
}

func TestConcurrentRefreshesNeverReuseARotatedToken(t *testing.T) {
	issuer := &fakeIssuer{}
	m, _ := newTestManager(t, issuer)
	m.Now = func() time.Time { return time.Now().Add(10 * time.Minute) } // every cached token is stale
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Separate managers model separate processes sharing the store and lock file.
			other := *m
			if _, err := other.Token(context.Background(), "portal", ""); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if issuer.revoked {
		t.Fatal("a rotated refresh token was reused")
	}
}

func TestInvalidGrantEndsTheSession(t *testing.T) {
	issuer := &fakeIssuer{}
	m, _ := newTestManager(t, issuer)
	issuer.revoked = true
	if _, err := m.Token(context.Background(), "site", ""); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("want ErrSessionEnded, got %v", err)
	}
	if _, err := m.Credentials(); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("credentials should be removed, got %v", err)
	}
}

func TestWithoutRefreshUsesOnlyCachedToken(t *testing.T) {
	issuer := &fakeIssuer{}
	m, _ := newTestManager(t, issuer)
	ctx := WithoutRefresh(context.Background())
	if _, err := m.Token(ctx, "portal", ""); err != nil {
		t.Fatalf("cached token: %v", err)
	}
	if _, err := m.Token(ctx, "portal", "at-initial"); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("rejected token: %v", err)
	}
	if _, err := m.Token(ctx, "site", ""); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("uncached token: %v", err)
	}
	if issuer.refreshes.Load() != 0 {
		t.Fatal("read-only token use reached the issuer")
	}
}
