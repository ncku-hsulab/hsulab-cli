package site

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

// fakeProfile serves /api/v1/profile and the media upload it relies on.
type fakeProfile struct {
	mu       sync.Mutex
	profile  map[string]any
	patches  []map[string]any
	uploads  int
	photos   []photoUpload
	removed  []string
	conflict bool
}

type photoUpload struct {
	kind, crop, contentType string
}

func newFakeProfile() *fakeProfile {
	return &fakeProfile{profile: map[string]any{
		"id": "m1", "slug": "hm-wang", "url": "/zh/members/hm-wang", "isListed": true, "version": float64(7),
		"displayName": "王小明", "title": "博士班研究生", "displayNameEn": nil, "titleEn": "PhD student",
		"publicEmail": "hm@example.edu", "secondaryEmail": nil, "websiteUrl": nil, "office": "工程館 501",
		"officeEn": nil, "researchInterests": nil, "researchInterestsEn": nil,
		"bioHtml": "<p>我研究醫學影像。</p>", "bioHtmlEn": nil,
		"photos": map[string]any{"avatar": nil, "portrait": map[string]any{"url": "/media/members/m1/portrait?t=1", "updatedAt": "2026-12-04T00:00:00.000Z"}},
		"works":  map[string]any{"publications": []any{map[string]any{"id": "p1", "title": "Paper", "year": 2026, "venue": "MICCAI"}}, "posts": []any{}},
	}}
}

func (s *fakeProfile) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer site-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/profile":
		_ = json.NewEncoder(w).Encode(s.profile)
	case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/profile":
		body := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.patches = append(s.patches, body)
		if s.conflict || body["version"] != s.profile["version"] {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"conflict"}`)
			return
		}
		for key, value := range body {
			if key != "version" {
				s.profile[key] = value
			}
		}
		s.profile["version"] = body["version"].(float64) + 1
		_, _ = fmt.Fprintf(w, `{"id":"m1","version":%v}`, s.profile["version"])
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/media":
		s.uploads++
		id := mediaID(s.uploads)
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"id":%q,"url":"/media/content/%s","width":640,"height":480}`, id, id)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/profile/photos/") && strings.HasSuffix(r.URL.Path, "/remove"):
		kind := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/profile/photos/"), "/remove")
		s.removed = append(s.removed, kind)
		_, _ = fmt.Fprintf(w, `{"kind":%q}`, kind)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/profile/photos/"):
		kind := strings.TrimPrefix(r.URL.Path, "/api/v1/profile/photos/")
		if err := r.ParseMultipartForm(16 << 20); err != nil {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			_, _ = io.WriteString(w, `{"error":"unsupported_media_type"}`)
			return
		}
		file := r.MultipartForm.File["file"][0]
		s.photos = append(s.photos, photoUpload{kind, r.FormValue("crop"), file.Header.Get("Content-Type")})
		_, _ = fmt.Fprintf(w, `{"kind":%q,"updatedAt":"2026-12-04T01:00:00.000Z","url":"/media/members/m1/%s?t=2"}`, kind, kind)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"not_found"}`)
	}
}

func profileSetup(t *testing.T) (*cmdtest.Env, *fakeProfile, string) {
	t.Helper()
	fake := newFakeProfile()
	env := cmdtest.New(t, http.NotFoundHandler(), fake)
	dir := t.TempDir()
	writePNG(t, filepath.Join(dir, "lab.png"))
	return env, fake, dir
}

func TestProfileExportRoundTripsWithoutChanges(t *testing.T) {
	env, fake, dir := profileSetup(t)
	path := filepath.Join(dir, "profile.md")
	if err := env.Run(NewCmd, "profile", "get", "--export", path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"version: 7", "displayName: 王小明", "format: html", "\n<p>我研究醫學影像。</p>\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("export lacks %q:\n%s", want, text)
		}
	}
	for _, unwanted := range []string{"works", "photos", "isListed", "slug", "bioHtml:"} {
		if strings.Contains(text, unwanted) {
			t.Errorf("export has read-only %q:\n%s", unwanted, text)
		}
	}
	if err := env.Run(NewCmd, "profile", "update", path); err != nil {
		t.Fatal(err)
	}
	sent := fake.patches[0]
	if sent["version"] != float64(7) || sent["bioHtml"] != "<p>我研究醫學影像。</p>" || sent["displayName"] != "王小明" {
		t.Fatalf("patch: %v", sent)
	}
	if _, has := sent["works"]; has {
		t.Fatal("read-only fields sent")
	}
}

func TestProfileUpdateUploadsBioImagesAndKeepsAbsentFields(t *testing.T) {
	env, fake, dir := profileSetup(t)
	path := filepath.Join(dir, "profile.md")
	writeText(t, path, "---\nversion: 7\ntitle: 博士後研究員\nwebsiteUrl: null\nbioHtmlEn: |\n  <p>Hi</p><img src=\"lab.png\" alt=\"Our lab\">\n---\n新的介紹。\n\n![實驗室合照](./lab.png)\n")
	if err := env.Run(NewCmd, "profile", "update", "--file", path); err != nil {
		t.Fatal(err)
	}
	if fake.uploads != 1 {
		t.Fatalf("the same file should upload once, got %d", fake.uploads)
	}
	sent := fake.patches[0]
	url := "/media/content/" + mediaID(1)
	if !strings.Contains(sent["bioHtml"].(string), `src="`+url+`"`) || !strings.Contains(sent["bioHtmlEn"].(string), `src="`+url+`"`) {
		t.Fatalf("images not rewritten: %v", sent)
	}
	if v, has := sent["websiteUrl"]; !has || v != nil {
		t.Fatal("null should clear websiteUrl")
	}
	if _, has := sent["displayName"]; has {
		t.Fatal("absent fields must not be sent")
	}
}

func TestProfileRefusesMissingAltUnknownKeysAndStaleVersions(t *testing.T) {
	defer i18n.Set(i18n.English)()
	env, fake, dir := profileSetup(t)
	path := filepath.Join(dir, "profile.md")

	writeText(t, path, "---\nversion: 7\n---\n![](./lab.png)\n")
	err := env.Run(NewCmd, "profile", "update", path)
	wantExit(t, err, clierr.ExitInvalid, "content_rejected")
	if !strings.Contains(env.Out.String()+err.Message, "alt") {
		t.Errorf("missing alt not reported: %s %s", env.Out.String(), err.Message)
	}
	if fake.uploads != 0 || len(fake.patches) != 0 {
		t.Fatal("nothing may be uploaded or saved")
	}

	writeText(t, path, "---\nversion: 7\nisListed: true\n---\n")
	wantExit(t, env.Run(NewCmd, "profile", "update", path), clierr.ExitUsage, "usage")

	writeText(t, path, "---\nversion: 3\ntitle: x\n---\n![Lab](./lab.png)\n")
	err = env.Run(NewCmd, "profile", "update", path)
	wantExit(t, err, clierr.ExitConflict, "conflict")
	if fake.uploads != 0 {
		t.Fatal("a stale file must be refused before uploading")
	}
	if !strings.Contains(err.Hint, "export") {
		t.Errorf("conflict hint: %q", err.Hint)
	}
	if len(fake.patches) != 0 {
		t.Fatal("a stale file must be refused before saving")
	}

	// A file without version still meets a concurrent change at the website.
	fake.conflict = true
	writeText(t, path, "---\ntitle: x\n---\n![Lab](./lab.png)\n")
	wantExit(t, env.Run(NewCmd, "profile", "update", path), clierr.ExitConflict, "conflict")
}

func TestProfileDryRunUploadsAndSavesNothing(t *testing.T) {
	env, fake, dir := profileSetup(t)
	path := filepath.Join(dir, "profile.md")
	writeText(t, path, "---\ntitle: x\n---\n![實驗室](./lab.png)\n")
	if err := env.Run(NewCmd, "profile", "validate", path); err != nil {
		t.Fatal(err)
	}
	// update --dry-run also asks the website, whose fake reports nothing for this path.
	_ = env.Run(NewCmd, "profile", "update", path, "--dry-run")
	if fake.uploads != 0 || len(fake.patches) != 0 {
		t.Fatalf("dry run uploaded %d, saved %d", fake.uploads, len(fake.patches))
	}
}

func TestProfilePhotoSetAndRemove(t *testing.T) {
	defer i18n.Set(i18n.English)()
	env, fake, dir := profileSetup(t)
	img := filepath.Join(dir, "lab.png")
	if err := env.Run(NewCmd, "profile", "photo", "set", img); err != nil {
		t.Fatal(err)
	}
	if err := env.Run(NewCmd, "profile", "photo", "set", img, "--kind", "portrait", "--crop", "0.2,0,0.5,1"); err != nil {
		t.Fatal(err)
	}
	if len(fake.photos) != 2 || fake.photos[0] != (photoUpload{"avatar", "", "image/png"}) ||
		fake.photos[1].kind != "portrait" || fake.photos[1].crop != `{"height":1,"width":0.5,"x":0.2,"y":0}` {
		t.Fatalf("photos: %+v", fake.photos)
	}
	wantExit(t, env.Run(NewCmd, "profile", "photo", "set", img, "--kind", "selfie"), clierr.ExitUsage, "usage")
	wantExit(t, env.Run(NewCmd, "profile", "photo", "set", img, "--crop", "0,0,0,1"), clierr.ExitUsage, "usage")
	svg := filepath.Join(dir, "logo.svg")
	writeText(t, svg, `<svg xmlns="http://www.w3.org/2000/svg"></svg>`)
	wantExit(t, env.Run(NewCmd, "profile", "photo", "set", svg), clierr.ExitInvalid, "unsupported_media_type")

	// Removing asks first; without a terminal it needs --yes.
	wantExit(t, env.Run(NewCmd, "profile", "photo", "remove"), clierr.ExitUsage, "usage")
	if err := env.Run(NewCmd, "profile", "photo", "remove", "--kind", "portrait", "--yes"); err != nil {
		t.Fatal(err)
	}
	if len(fake.removed) != 1 || fake.removed[0] != "portrait" {
		t.Fatalf("removed: %v", fake.removed)
	}
}
