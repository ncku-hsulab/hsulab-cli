package connect

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
)

// fakePortal answers POST /api/v1/me/connect-token with a new token each time and counts calls.
func fakePortal(t *testing.T, expiresIn int) (*api.Client, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/me/connect-token" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer portal-session" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var body struct {
			Resource string `json:"resource"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Resource != Resource {
			http.Error(w, "invalid_target", http.StatusBadRequest)
			return
		}
		n := calls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "connect-" + strconv.Itoa(int(n)), "token_type": "Bearer", "expires_in": expiresIn,
		})
	}))
	t.Cleanup(srv.Close)
	return &api.Client{
		BaseURL: srv.URL, HTTP: srv.Client(), Service: "Portal",
		Token: func(context.Context, string) (string, error) { return "portal-session", nil },
	}, &calls
}

func TestTokensMintOnceUntilMargin(t *testing.T) {
	portal, calls := fakePortal(t, 300)
	tokens := NewTokens(func() (*api.Client, error) { return portal, nil })
	clock := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	tokens.now = func() time.Time { return clock }

	first, err := tokens.Token(context.Background())
	if err != nil || first == "" {
		t.Fatalf("first token = %q, %v", first, err)
	}
	// Reused while more than 60 s of life remain.
	clock = clock.Add(239 * time.Second)
	again, _ := tokens.Token(context.Background())
	if again != first || calls.Load() != 1 {
		t.Fatalf("token reused = %v, calls = %d", again == first, calls.Load())
	}
	// Replaced once it is within 60 s of expiry.
	clock = clock.Add(2 * time.Second)
	next, err := tokens.Token(context.Background())
	if err != nil || next == first || calls.Load() != 2 {
		t.Fatalf("token not refreshed near expiry: next=%q calls=%d err=%v", next, calls.Load(), err)
	}
}

func TestTokensNeedPortalLogin(t *testing.T) {
	portal, _ := fakePortal(t, 300)
	portal.Token = func(context.Context, string) (string, error) { return "", errors.New("no session") }
	tokens := NewTokens(func() (*api.Client, error) { return portal, nil })
	if _, err := tokens.Token(context.Background()); err == nil {
		t.Fatal("a token was minted without a Portal session")
	}
}

func TestAuthorizedClientSendsConnectToken(t *testing.T) {
	portal, _ := fakePortal(t, 300)
	var seen string
	connectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(connectSrv.Close)
	t.Setenv("HSULAB_CONNECT", connectSrv.URL)
	client, err := NewAuthorizedClient(http.DefaultClient, NewTokens(func() (*api.Client, error) { return portal, nil }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListMachinesWithResponse(context.Background(), &ListMachinesParams{}); err != nil {
		t.Fatal(err)
	}
	if seen != "Bearer connect-1" {
		t.Fatalf("Connect request carried %q, want a Connect token from the Portal", seen)
	}
}

func TestUnauthorizedDropsCachedToken(t *testing.T) {
	portal, calls := fakePortal(t, 300)
	connectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "expired", http.StatusUnauthorized)
	}))
	t.Cleanup(connectSrv.Close)
	t.Setenv("HSULAB_CONNECT", connectSrv.URL)
	client, err := NewAuthorizedClient(http.DefaultClient, NewTokens(func() (*api.Client, error) { return portal, nil }))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		_, _ = client.ListMachinesWithResponse(context.Background(), &ListMachinesParams{})
	}
	if calls.Load() != 2 {
		t.Fatalf("a 401 should force a new Connect token: minted %d times", calls.Load())
	}
}
