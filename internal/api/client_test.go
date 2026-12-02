package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

func TestErrorMappingAndRefreshRetry(t *testing.T) {
	defer i18n.Set(i18n.English)()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer stale" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/ok":
			_, _ = io.WriteString(w, `{"value":1}`)
		case "/conflict":
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"route_revision_conflict"}`)
		case "/recent":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"recent_login_required"}`)
		case "/limited":
			w.Header().Set("Retry-After", "12")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":"rate_limited","retryAfter":12}`)
		case "/rejected":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(w, `{"error":"content_rejected","details":{"field":"body","removed":[{"kind":"element","name":"img"}]}}`)
		}
	}))
	defer srv.Close()
	issued := []string{}
	client := &Client{BaseURL: srv.URL, HTTP: srv.Client(), Service: "Portal", Token: func(_ context.Context, rejected string) (string, error) {
		token := "stale"
		if rejected != "" {
			token = "fresh"
		}
		issued = append(issued, token)
		return token, nil
	}}
	var out struct{ Value int }
	if err := client.Do(context.Background(), Request{Method: http.MethodGet, Path: "/ok"}, &out); err != nil || out.Value != 1 {
		t.Fatalf("ok: %v %+v", err, out)
	}
	if len(issued) != 2 || issued[1] != "fresh" {
		t.Fatalf("401 should trigger exactly one refresh, got %v", issued)
	}
	for path, want := range map[string]clierr.ExitCode{
		"/conflict": clierr.ExitConflict, "/recent": clierr.ExitForbidden, "/limited": clierr.ExitRateLimited, "/rejected": clierr.ExitInvalid,
	} {
		err := client.Do(context.Background(), Request{Method: http.MethodPost, Path: path}, nil)
		var e *clierr.Error
		if !errors.As(err, &e) || e.Exit != want {
			t.Errorf("%s: want exit %d, got %v", path, want, err)
			continue
		}
		if path == "/rejected" && e.Details == nil {
			t.Error("details not kept")
		}
		if path == "/limited" && e.Hint != "retry after 12s" {
			t.Errorf("retry hint: %q", e.Hint)
		}
	}
}
