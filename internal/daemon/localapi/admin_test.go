package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// resetBackend is a fakeBackend that can also sign a reset-lock version, and counts the calls that got in.
type resetBackend struct {
	*fakeBackend
	resets  int
	genesis int
}

func (b *resetBackend) ResetLock(context.Context, ResetLockRequest) (json.RawMessage, error) {
	b.resets++
	return json.RawMessage(`{"ok":true}`), nil
}

func (b *resetBackend) Genesis(ctx context.Context, req GenesisRequest) (uint64, error) {
	b.genesis++
	return b.fakeBackend.Genesis(ctx, req)
}

// do sends one request to the handler as a connection whose peer is p (nil: no peer identity at all).
func do(t *testing.T, h http.Handler, method, path string, body string, p *Peer) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), method, path, bytes.NewBufferString(body))
	if p != nil {
		req = req.WithContext(WithPeer(req.Context(), *p))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// An owner's ordinary account (not root) gets 403 on every machine-authority endpoint, and the backend is not called.
func TestOwnerWithoutRootIsForbiddenFromMachineAuthority(t *testing.T) {
	owner := &Peer{UID: 501}
	b := &resetBackend{fakeBackend: &fakeBackend{}}
	h := Handler(b)
	cases := []struct{ method, path, body string }{
		{http.MethodPost, "/v1/reset-lock", `{"signers":[]}`},
		{http.MethodPost, "/v1/genesis", `{"signers":[],"envelope":{}}`},
		{http.MethodPost, "/v1/restart", ``},
	}
	for _, c := range cases {
		rec := do(t, h, c.method, c.path, c.body, owner)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s as uid 501: status %d, want 403 (%s)", c.path, rec.Code, rec.Body.String())
		}
	}
	if b.resets != 0 || b.genesis != 0 || b.restarted {
		t.Fatalf("a non-root owner reached the backend: resets=%d genesis=%d restarted=%v", b.resets, b.genesis, b.restarted)
	}
}

// A connection that carries no peer identity is refused the same way: nothing is verified, so nothing is trusted.
func TestUnidentifiedPeerIsForbidden(t *testing.T) {
	b := &resetBackend{fakeBackend: &fakeBackend{}}
	rec := do(t, Handler(b), http.MethodPost, "/v1/reset-lock", `{"signers":[]}`, nil)
	if rec.Code != http.StatusForbidden || b.resets != 0 {
		t.Fatalf("unidentified peer reached reset-lock: status %d resets %d", rec.Code, b.resets)
	}
}

// Root and an elevated Windows administrator reach the endpoints.
func TestAdministratorReachesMachineAuthority(t *testing.T) {
	root := &Peer{UID: 0, Administrator: true}
	b := &resetBackend{fakeBackend: &fakeBackend{}}
	rec := do(t, Handler(b), http.MethodPost, "/v1/reset-lock", `{"signers":[]}`, root)
	if rec.Code != http.StatusOK || b.resets != 1 {
		t.Fatalf("root reset-lock: status %d resets %d", rec.Code, b.resets)
	}
	rec = do(t, Handler(b), http.MethodPost, "/v1/genesis", `{"signers":[],"envelope":{}}`, root)
	if rec.Code != http.StatusOK || b.genesis != 1 {
		t.Fatalf("root genesis: status %d genesis %d", rec.Code, b.genesis)
	}
}

// A non-root owner on the real Unix socket gets 403 on reset-lock: the peer identity from the accepted
// connection reaches the handler.
func TestOwnerAccountGets403OnResetLockOverSocket(t *testing.T) {
	if isRoot() {
		t.Skip("root is the administrator; the owner-without-root case needs a non-root test process")
	}
	path, _ := startResetServer(t, Allowlist{UIDs: []int{currentUID()}})
	client := NewClient(path)
	ctx, cancel := context.WithTimeout(context.Background(), 5e9)
	defer cancel()
	var out struct{}
	err := client.Post(ctx, "reset-lock", []byte(`{"signers":[]}`), &out)
	var p *Problem
	if !errors.As(err, &p) || p.Code != "forbidden_not_administrator" {
		t.Fatalf("owner reset-lock error = %v, want forbidden_not_administrator", err)
	}
}
