package site

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

// fakeContent is one published blog post with unpublished changes (a draft revision).
type fakeContent struct {
	mu       sync.Mutex
	version  float64
	revision bool
	actions  []string // "action@version"
}

func (s *fakeContent) item() map[string]any {
	item := map[string]any{
		"id": "p1", "kind": "blog", "slug": "gpu", "title": "GPU cluster, revised", "status": "PUBLISHED",
		"version": s.version, "locale": "zh", "body": "<p>x</p>", "bodyFormat": "RICH_HTML",
		"published": map[string]any{"slug": "gpu", "title": "GPU cluster", "locale": "zh"}, "revision": nil,
	}
	if s.revision {
		item["revision"] = map[string]any{"updatedAt": "2026-12-06T08:00:00Z", "editor": "Ada"}
	} else {
		item["title"] = "GPU cluster"
	}
	return item
}

func (s *fakeContent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	body := map[string]any{}
	_ = json.NewDecoder(r.Body).Decode(&body)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/content":
		it := s.item()
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{map[string]any{
			"id": "p1", "kind": "blog", "slug": "gpu", "title": it["title"], "status": "PUBLISHED", "version": s.version,
			"updatedAt": "2026-12-06T08:00:00Z", "locale": "zh", "revision": s.revision, "languages": []any{},
		}}, "viewer": map[string]any{"level": "member", "memberId": "m1"}, "nextCursor": nil})
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/content/blog/p1":
		_ = json.NewEncoder(w).Encode(s.item())
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/content/blog/p1/"):
		action := strings.TrimPrefix(r.URL.Path, "/api/v1/content/blog/p1/")
		v, _ := body["version"].(float64)
		s.actions = append(s.actions, action+"@"+jsonNum(v))
		if v != s.version {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"conflict"}`)
			return
		}
		s.revision = false
		s.version++
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "p1", "version": s.version})
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"not_found"}`)
	}
}

func jsonNum(v float64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestContentRevisionShownAndPublished(t *testing.T) {
	defer i18n.Set(i18n.English)()
	fake := &fakeContent{version: 4, revision: true}
	env := cmdtest.New(t, http.NotFoundHandler(), fake)
	env.Factory.Output.Format = "table"

	if err := env.Run(NewCmd, "content", "list"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(env.Out.String(), "PUBLISHED + unpublished changes") {
		t.Fatalf("list does not mark the changes:\n%s", env.Out)
	}
	env.Out.Reset()
	if err := env.Run(NewCmd, "content", "get", "blog", "p1"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Unpublished changes", "by Ada", "GPU cluster", "publish-update blog p1"} {
		if !strings.Contains(env.Out.String(), want) {
			t.Errorf("get lacks %q:\n%s", want, env.Out)
		}
	}

	// A stale --version is refused; without it the current version is used.
	if err := env.Run(NewCmd, "content", "publish-update", "blog", "p1", "--version", "3"); err == nil || err.Code != "conflict" {
		t.Fatalf("stale version: %v", err)
	}
	if err := env.Run(NewCmd, "content", "publish-update", "blog", "p1"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fake.actions, ","); got != "publish-update@3,publish-update@4" {
		t.Fatalf("actions %s", got)
	}
	fake.revision = true
	if err := env.Run(NewCmd, "content", "discard", "blog", "p1"); err != nil {
		t.Fatal(err)
	}
	if last := fake.actions[len(fake.actions)-1]; last != "discard@5" || fake.revision {
		t.Fatalf("discard sent %s", last)
	}
}

// update --publish on a published item publishes the revision, not the draft.
func TestUpdatePublishUsesPublishUpdate(t *testing.T) {
	fake := &fakeContent{version: 4}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			fake.mu.Lock()
			fake.version++
			fake.revision = true
			v := fake.version
			fake.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "p1", "version": v})
			return
		}
		fake.ServeHTTP(w, r)
	})
	env := cmdtest.New(t, http.NotFoundHandler(), handler)
	path := filepath.Join(t.TempDir(), "post.md")
	if err := os.WriteFile(path, []byte("---\nkind: blog\nid: p1\ntitle: GPU cluster, revised\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := env.Run(NewCmd, "content", "update", "--file", path, "--publish"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fake.actions, ","); got != "publish-update@5" {
		t.Fatalf("actions %s", got)
	}
}
