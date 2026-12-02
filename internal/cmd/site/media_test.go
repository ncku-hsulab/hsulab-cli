package site

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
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

// fakeSite serves the website endpoints the image flow uses and records what it receives.
type fakeSite struct {
	mu         sync.Mutex
	uploads    []upload
	uploadFail int // HTTP status to answer uploads with, when set
	created    map[string]any
	updated    map[string]any
	validated  map[string]any
	altMissing bool // publish answers alt_required for the first stored image
	stored     string
	nextID     int
}

type upload struct {
	field, filename, contentType string
	size                         int
}

func mediaID(n int) string { return fmt.Sprintf("c%024d", n) }

func (s *fakeSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer site-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	decode := func() map[string]any {
		body := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		return body
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/media":
		if s.uploadFail != 0 {
			w.WriteHeader(s.uploadFail)
			code := map[int]string{413: "payload_too_large", 415: "unsupported_media_type", 429: "rate_limited", 403: "forbidden"}[s.uploadFail]
			_, _ = fmt.Fprintf(w, `{"error":%q,"message":"refused","retryAfter":30}`, code)
			return
		}
		if err := r.ParseMultipartForm(16 << 20); err != nil {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			_, _ = io.WriteString(w, `{"error":"unsupported_media_type","message":"not multipart"}`)
			return
		}
		for field, files := range r.MultipartForm.File {
			for _, file := range files {
				s.uploads = append(s.uploads, upload{field, file.Filename, file.Header.Get("Content-Type"), int(file.Size)})
			}
		}
		s.nextID++
		id := mediaID(s.nextID)
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"id":%q,"url":"/media/content/%s","width":640,"height":480}`, id, id)
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/content":
		s.created = decode()
		s.stored, _ = s.created["body"].(string)
		_, _ = io.WriteString(w, `{"id":"p1","version":1}`)
	case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/content/blog/p1":
		s.updated = decode()
		s.stored, _ = s.updated["body"].(string)
		_, _ = io.WriteString(w, `{"id":"p1","version":2}`)
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/content/blog/p1/publish":
		if s.altMissing {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = fmt.Fprintf(w, `{"error":"alt_required","message":"Every image needs alt text before publishing.","details":{"images":[{"id":%q,"position":2}]}}`, mediaID(1))
			return
		}
		_, _ = io.WriteString(w, `{"id":"p1","version":3}`)
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/content/blog/p1":
		body, _ := json.Marshal(s.stored)
		_, _ = fmt.Fprintf(w, `{"id":"p1","kind":"blog","title":"T","slug":"t","status":"DRAFT","version":1,"body":%s,"bodyFormat":"RICH_HTML","tags":[]}`, body)
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/publications":
		s.created = decode()
		_, _ = io.WriteString(w, `{"id":"pub1","version":1}`)
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/publications/pub1":
		_, _ = io.WriteString(w, `{"id":"pub1","title":"P","status":"DRAFT","version":1}`)
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/rich-text/validate":
		s.validated = decode()
		_, _ = fmt.Fprintf(w, `{"ok":false,"sanitized":"","removed":[{"kind":"image","name":%q,"path":"img[1]","reason":"unavailable"}]}`, placeholderSrc)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"not_found"}`)
	}
}

func writePNG(t *testing.T, path string) {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 4, 3))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeText(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func setup(t *testing.T) (*cmdtest.Env, *fakeSite, string) {
	t.Helper()
	fake := &fakeSite{}
	env := cmdtest.New(t, http.NotFoundHandler(), fake)
	dir := t.TempDir()
	writePNG(t, filepath.Join(dir, "fig.png"))
	return env, fake, dir
}

func wantExit(t *testing.T, err *clierr.Error, exit clierr.ExitCode, code string) {
	t.Helper()
	if err == nil || err.Exit != exit || err.Code != code {
		t.Fatalf("want exit %d %s, got %+v", exit, code, err)
	}
}

func TestMediaUploadPrintsURLAndSnippets(t *testing.T) {
	env, fake, dir := setup(t)
	if err := env.Run(NewCmd, "media", "upload", filepath.Join(dir, "fig.png"), "--alt", `Chart "A" [v2]`); err != nil {
		t.Fatal(err)
	}
	if len(fake.uploads) != 1 || fake.uploads[0] != (upload{"file", "fig.png", "image/png", fake.uploads[0].size}) {
		t.Fatalf("uploads: %+v", fake.uploads)
	}
	out := map[string]any{}
	if err := json.Unmarshal(env.Out.Bytes(), &out); err != nil {
		t.Fatal(err, env.Out.String())
	}
	url := "/media/content/" + mediaID(1)
	if out["url"] != url || out["width"] != float64(640) || out["markdown"] != `![Chart "A" \[v2\]](`+url+`)` ||
		out["html"] != `<img src="`+url+`" alt="Chart &#34;A&#34; [v2]" width="640" height="480">` {
		t.Fatalf("%v", out)
	}
}

func TestMediaUploadRefusesLocallyAndMapsServerErrors(t *testing.T) {
	defer i18n.Set(i18n.English)()
	env, fake, dir := setup(t)
	svg := filepath.Join(dir, "logo.svg")
	writeText(t, svg, `<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"></svg>`)
	wantExit(t, env.Run(NewCmd, "media", "upload", svg), clierr.ExitInvalid, "unsupported_media_type")
	wantExit(t, env.Run(NewCmd, "media", "upload", filepath.Join(dir, "nope.png")), clierr.ExitInvalid, "image_not_found")
	if len(fake.uploads) != 0 {
		t.Fatal("refused files were uploaded")
	}
	for status, want := range map[int]struct {
		exit clierr.ExitCode
		code string
	}{
		413: {clierr.ExitInvalid, "payload_too_large"},
		415: {clierr.ExitInvalid, "unsupported_media_type"},
		429: {clierr.ExitRateLimited, "rate_limited"},
		403: {clierr.ExitForbidden, "forbidden"},
	} {
		fake.uploadFail = status
		err := env.Run(NewCmd, "media", "upload", filepath.Join(dir, "fig.png"))
		wantExit(t, err, want.exit, want.code)
		if !strings.Contains(err.Message, "fig.png") {
			t.Errorf("%d: message does not name the file: %s", status, err.Message)
		}
		if status == 429 && !strings.Contains(err.Hint, "30s") {
			t.Errorf("rate limit hint: %s", err.Hint)
		}
	}
}

func TestCreateUploadsLocalImagesOnceAndRewrites(t *testing.T) {
	defer i18n.Set(i18n.English)()
	env, fake, dir := setup(t)
	if err := os.Mkdir(filepath.Join(dir, "img"), 0o700); err != nil {
		t.Fatal(err)
	}
	writePNG(t, filepath.Join(dir, "img", "圖 二.png"))
	kept := "/media/content/" + mediaID(99)
	post := filepath.Join(dir, "post.md")
	writeText(t, post, "---\nkind: blog\nslug: t\ntitle: T\n---\nText.\n\n![first](./fig.png)\n\n"+
		"![again]("+filepath.ToSlash(filepath.Join(dir, "fig.png"))+")\n\n![](<img/圖 二.png>)\n\n"+
		`<img src="`+kept+`" alt="kept" width="1" height="1">`+"\n")
	if err := env.Run(NewCmd, "content", "create", "--file", post); err != nil {
		t.Fatal(err)
	}
	if len(fake.uploads) != 2 {
		t.Fatalf("want 2 uploads (fig.png deduplicated), got %+v", fake.uploads)
	}
	body := fake.created["body"].(string)
	first := `src="/media/content/` + mediaID(1) + `"`
	if strings.Count(body, first) != 2 || !strings.Contains(body, `src="/media/content/`+mediaID(2)+`"`) ||
		!strings.Contains(body, `src="`+kept+`"`) || !strings.Contains(body, `width="640" height="480"`) || strings.Contains(body, "fig.png") {
		t.Fatalf("body not rewritten: %s", body)
	}
	if !strings.Contains(env.ErrOut.String(), "image 3") || !strings.Contains(env.ErrOut.String(), "no alt text") {
		t.Fatalf("missing alt warning: %s", env.ErrOut.String())
	}
}

func TestCreateRefusesExternalImagesBeforeUploading(t *testing.T) {
	env, fake, dir := setup(t)
	for _, src := range []string{"https://example.org/a.png", "data:image/png;base64,AAAA", "//cdn.example/x.png"} {
		post := filepath.Join(dir, "post.md")
		writeText(t, post, "---\nkind: blog\nslug: t\ntitle: T\n---\n![ok](./fig.png)\n\n<img src=\""+src+"\" alt=\"x\">\n")
		err := env.Run(NewCmd, "content", "create", "--file", post)
		wantExit(t, err, clierr.ExitInvalid, "content_rejected")
		if !strings.Contains(err.Message, "not allowed as images") {
			t.Errorf("%s: %s", src, err.Message)
		}
	}
	missing := filepath.Join(dir, "missing.md")
	writeText(t, missing, "---\nkind: blog\nslug: t\ntitle: T\n---\n![ok](./fig.png) ![gone](./gone.png)\n")
	err := env.Run(NewCmd, "content", "create", "--file", missing)
	wantExit(t, err, clierr.ExitInvalid, "content_rejected")
	if !strings.Contains(err.Message, "gone.png") {
		t.Errorf("missing file: %s", err.Message)
	}
	if len(fake.uploads) != 0 || fake.created != nil {
		t.Fatalf("uploaded or created despite refused images: %+v %v", fake.uploads, fake.created)
	}
}

func TestPublishNamesImagesWithoutAlt(t *testing.T) {
	defer i18n.Set(i18n.English)()
	env, fake, dir := setup(t)
	fake.altMissing = true
	post := filepath.Join(dir, "post.md")
	writeText(t, post, "---\nkind: blog\nslug: t\ntitle: T\n---\nText.\n\n![](./fig.png)\n")
	err := env.Run(NewCmd, "content", "create", "--file", post, "--publish")
	wantExit(t, err, clierr.ExitInvalid, "alt_required")
	if !strings.Contains(err.Message, "image 2 (./fig.png)") || !strings.Contains(err.Hint, "draft was created (id p1)") {
		t.Fatalf("%s / %s", err.Message, err.Hint)
	}
	err = env.Run(NewCmd, "content", "publish", "blog", "p1")
	wantExit(t, err, clierr.ExitInvalid, "alt_required")
	if !strings.Contains(err.Message, "image 2 (/media/content/"+mediaID(1)+")") {
		t.Fatal(err.Message)
	}
}

func TestExportedImagesRoundTripWithoutUploads(t *testing.T) {
	env, fake, dir := setup(t)
	fake.stored = `<p>Text.</p><img src="/media/content/` + mediaID(7) + `" alt="A figure" width="640" height="480">`
	exported := filepath.Join(dir, "export.html")
	if err := env.Run(NewCmd, "content", "get", "blog", "p1", "--export", exported); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exported)
	if err != nil || !strings.Contains(string(data), `src="/media/content/`+mediaID(7)+`"`) {
		t.Fatalf("export: %s %v", data, err)
	}
	if err := env.Run(NewCmd, "validate", exported); err != nil {
		t.Fatalf("exported file does not validate: %v %s", err, env.Out.String())
	}
	if err := env.Run(NewCmd, "content", "update", "--file", exported); err != nil {
		t.Fatal(err)
	}
	if len(fake.uploads) != 0 || !strings.Contains(fake.updated["body"].(string), `src="/media/content/`+mediaID(7)+`"`) {
		t.Fatalf("uploads %v, body %v", fake.uploads, fake.updated["body"])
	}
}

func TestValidateReportsImagesWithoutUploading(t *testing.T) {
	env, fake, dir := setup(t)
	post := filepath.Join(dir, "post.md")
	writeText(t, post, "Text.\n\n![A chart](./fig.png)\n")
	if err := env.Run(NewCmd, "validate", post, "--remote"); err != nil {
		t.Fatalf("%v %s", err, env.Out.String())
	}
	if len(fake.uploads) != 0 {
		t.Fatal("validate uploaded")
	}
	if !strings.Contains(fake.validated["body"].(string), placeholderSrc) {
		t.Fatalf("remote got %v", fake.validated["body"])
	}
	var out struct {
		Images []imageRef      `json:"images"`
		Remote map[string]any  `json:"remote"`
		Local  json.RawMessage `json:"local"`
	}
	if err := json.Unmarshal(env.Out.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Images) != 1 || out.Images[0].Action != "upload" || out.Images[0].Format != "png" || out.Images[0].Src != "./fig.png" || out.Remote["ok"] != true {
		t.Fatalf("%s", env.Out.String())
	}
}

func TestPublicationUploadsBodyAndBodyEnImages(t *testing.T) {
	env, fake, dir := setup(t)
	paper := filepath.Join(dir, "paper.md")
	writeText(t, paper, "---\ntitle: P\ntype: RESEARCH\nbodyEn: '<p>EN</p><img src=\"fig.png\" alt=\"en\">'\n---\nZH\n\n![zh](fig.png)\n")
	if err := env.Run(NewCmd, "publication", "create", "--file", paper); err != nil {
		t.Fatal(err)
	}
	url := `src="/media/content/` + mediaID(1) + `"`
	if len(fake.uploads) != 1 || !strings.Contains(fake.created["body"].(string), url) || !strings.Contains(fake.created["bodyEn"].(string), url) {
		t.Fatalf("uploads %v, payload %v", fake.uploads, fake.created)
	}
}

func TestSniffImage(t *testing.T) {
	ftyp := func(brands ...string) []byte {
		box := []byte{0, 0, 0, byte(8 + 4*len(brands)), 'f', 't', 'y', 'p'}
		for _, b := range brands {
			box = append(box, b...)
		}
		return box
	}
	cases := map[string][]byte{
		"jpeg": {0xff, 0xd8, 0xff, 0xe0},
		"gif":  []byte("GIF89a..."),
		"webp": []byte("RIFF\x00\x00\x00\x00WEBPVP8 "),
		"avif": ftyp("avif", "\x00\x00\x00\x00", "mif1", "avif"),
		"heic": ftyp("heic", "\x00\x00\x00\x00", "mif1", "heic"),
		"svg":  []byte("\n<svg xmlns='http://www.w3.org/2000/svg'/>"),
		"":     []byte("hello"),
	}
	for want, head := range cases {
		if got := sniffImage(head); got != want {
			t.Errorf("%q: got %q, want %q", head, got, want)
		}
	}
}
