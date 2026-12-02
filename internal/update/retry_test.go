package update

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fastRetries removes the real waits for the duration of a test.
func fastRetries(t *testing.T) {
	t.Helper()
	prevDelays, prevJitter := retryDelays, retryJitter
	retryDelays = []time.Duration{time.Millisecond}
	retryJitter = 0
	t.Cleanup(func() { retryDelays, retryJitter = prevDelays, prevJitter })
}

// A transient 618 on the first try, then the file: the download succeeds on the second try.
func TestDownloadRetriesTransientStatus(t *testing.T) {
	fastRetries(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(618)
			return
		}
		_, _ = w.Write([]byte("payload"))
	}))
	defer srv.Close()
	got, err := download(context.Background(), srv.Client(), Asset{Name: "checksums.txt.sigstore.json", URL: srv.URL}, 1<<20)
	if err != nil || string(got) != "payload" || hits.Load() != 2 {
		t.Fatalf("download = %q, %v after %d requests; want the file on try 2", got, err, hits.Load())
	}
}

// Four 618 responses in a row: the error is zh-Hant, names the status and the attempt count, and says the current
// version is unaffected.
func TestDownloadGivesUpAfterFourAttemptsInZhHant(t *testing.T) {
	fastRetries(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(618)
	}))
	defer srv.Close()
	_, err := download(context.Background(), srv.Client(), Asset{Name: "checksums.txt.sigstore.json", URL: srv.URL}, 1<<20)
	if err == nil {
		t.Fatal("download succeeded against 618 every time")
	}
	if hits.Load() != retryAttempts {
		t.Fatalf("requests = %d, want %d", hits.Load(), retryAttempts)
	}
	msg := err.Error()
	for _, want := range []string{"從 GitHub 下載 checksums.txt.sigstore.json 失敗", "HTTP 618", "已嘗試 4 次", "目前版本不受影響"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error %q lacks %q", msg, want)
		}
	}
}

// A body cut short of its Content-Length is a transient failure, and the next try gets the whole file.
func TestDownloadRetriesTruncatedBody(t *testing.T) {
	fastRetries(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte("short"))
			return
		}
		_, _ = w.Write([]byte("whole file"))
	}))
	defer srv.Close()
	got, err := download(context.Background(), srv.Client(), Asset{Name: "hsulab.tar.gz", URL: srv.URL}, 1<<20)
	if err != nil || string(got) != "whole file" || hits.Load() != 2 {
		t.Fatalf("download = %q, %v after %d requests; want a retry after the truncated body", got, err, hits.Load())
	}
}

// 404 is final: one request, and the message names the status.
func TestDownloadDoesNotRetryNotFound(t *testing.T) {
	fastRetries(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.NotFound(w, nil)
	}))
	defer srv.Close()
	_, err := download(context.Background(), srv.Client(), Asset{Name: "x.tar.gz", URL: srv.URL}, 1<<20)
	if err == nil || hits.Load() != 1 || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("404: err = %v after %d requests; want one request and an error naming 404", err, hits.Load())
	}
}

// Each try requests the download URL again, so the redirect to a signed URL is issued fresh every time.
func TestEachAttemptRequestsAFreshSignedURL(t *testing.T) {
	fastRetries(t)
	var mu sync.Mutex
	var signed []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/dl/") {
			mu.Lock()
			token := fmt.Sprintf("sig-%d", len(signed)+1)
			mu.Unlock()
			http.Redirect(w, r, "/signed/"+token, http.StatusFound)
			return
		}
		mu.Lock()
		signed = append(signed, r.URL.Path)
		n := len(signed)
		mu.Unlock()
		if n < 3 {
			w.WriteHeader(618)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	got, err := download(context.Background(), srv.Client(), Asset{Name: "x", URL: srv.URL + "/dl/x"}, 1<<20)
	if err != nil || string(got) != "ok" {
		t.Fatalf("download = %q, %v", got, err)
	}
	seen := map[string]bool{}
	for _, p := range signed {
		seen[p] = true
	}
	if len(signed) != 3 || len(seen) != 3 {
		t.Fatalf("signed URLs requested = %v; want three distinct ones", signed)
	}
}

// The release lookup retries a 5xx and then answers; a 404 is still the "no release yet" message.
func TestLatestRetriesAndKeepsNotFoundMessage(t *testing.T) {
	fastRetries(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "v1.2.3", "html_url": "u"})
	}))
	defer srv.Close()
	prev := apiBase
	apiBase = srv.URL
	t.Cleanup(func() { apiBase = prev })
	rel, err := Latest(context.Background(), srv.Client())
	if err != nil || rel.Tag != "v1.2.3" || hits.Load() != 2 {
		t.Fatalf("Latest = %+v, %v after %d requests", rel, err, hits.Load())
	}

	notFound := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) }))
	defer notFound.Close()
	apiBase = notFound.URL
	if _, err := Latest(context.Background(), notFound.Client()); err == nil || !strings.Contains(err.Error(), "還沒有已發布的版本") {
		t.Fatalf("404 release lookup: %v", err)
	}
}

func TestLatestFallsBackToTheWebRedirectWhenTheAPIRefuses(t *testing.T) {
	fastRetries(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/repos/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		http.Redirect(w, r, "/owner/repo/releases/tag/v9.8.7", http.StatusFound)
	}))
	defer srv.Close()
	prevAPI, prevWeb := apiBase, webBase
	apiBase, webBase = srv.URL, srv.URL
	t.Cleanup(func() { apiBase, webBase = prevAPI, prevWeb })
	rel, err := Latest(context.Background(), srv.Client())
	if err != nil || rel.Tag != "v9.8.7" {
		t.Fatalf("Latest = %+v, %v", rel, err)
	}
	for _, name := range []string{archiveName("v9.8.7"), "checksums.txt", "checksums.txt.sigstore.json"} {
		a, err := rel.asset(name)
		if err != nil || !strings.HasSuffix(a.URL, "/releases/download/v9.8.7/"+name) {
			t.Fatalf("asset %s = %+v, %v", name, a, err)
		}
	}
	tagged, err := ByTag(context.Background(), srv.Client(), "v1.0.0")
	if err != nil || tagged.Tag != "v1.0.0" {
		t.Fatalf("ByTag = %+v, %v", tagged, err)
	}
}
