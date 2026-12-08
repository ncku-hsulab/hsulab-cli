package application

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

func TestIconPreset(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := newFake()
	presetPath := appsPath + "/" + wikiID + "/icon/preset"
	p.answers["POST "+presetPath] = reply(`{"ok":true,"iconId":"` + linkA + `"}`)
	env := cmdtest.New(t, p, nil)
	// An unquoted # starts a shell comment, so the color also works without it; a lower-case
	// name without its suffix becomes the export name.
	if err := env.Run(NewCmd, "icon", "set-preset", "wiki", "--icon", "home", "--color", "c62a36"); err != nil {
		t.Fatal(err)
	}
	sent := p.sent("POST", presetPath)[0]
	if sent.ifMatch != "none" || sent.body["icon"] != "HomeIcon" || sent.body["color"] != "#C62A36" {
		t.Fatalf("preset: %+v", sent)
	}
	// Aliases and kebab case become the glyph's name, which the Portal's pattern accepts.
	for in, want := range map[string]string{"House": "HomeIcon", "Plus": "AddIcon", "plus": "PlusIcon", "book-open-01": "BookOpenIcon", "Home01Icon": "HomeIcon"} {
		if err := env.Run(NewCmd, "icon", "set-preset", "wiki", "--icon", in, "--color", "1D5FD1"); err != nil {
			t.Fatal(err)
		}
		all := p.sent("POST", presetPath)
		if got := all[len(all)-1].body["icon"]; got != want {
			t.Fatalf("--icon %s sent %v, want %s", in, got, want)
		}
	}
	// A name in no glyph is refused here, before anything is sent.
	before := len(p.calls)
	err := env.Run(NewCmd, "icon", "set-preset", "grafana", "--icon", "NoSuchThingIcon", "--color", "#1D5FD1")
	if err == nil || err.Code != "unknown_icon" || err.Exit != clierr.ExitInvalid || !strings.Contains(err.Hint, "hsulab app icon search") {
		t.Fatalf("unknown icon: %+v", err)
	}
	if len(p.calls) != before {
		t.Fatal("an unknown icon must not reach the Portal")
	}
	// Grafana has an icon: its ID is the version. The Portal's refusals get hints too.
	p.answers["POST "+appsPath+"/"+grafanaID+"/icon/preset"] = func(w http.ResponseWriter, _ call) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_color"}`))
	}
	err = env.Run(NewCmd, "icon", "set-preset", "grafana", "--icon", "HomeIcon", "--color", "red")
	if err == nil || err.Code != "invalid_color" || !strings.Contains(err.Hint, "RRGGBB") {
		t.Fatalf("invalid color: %+v", err)
	}
	if got := p.sent("POST", appsPath+"/"+grafanaID+"/icon/preset")[0]; got.ifMatch != tokenID || got.body["color"] != "RED" {
		t.Fatalf("version and color: %+v", got)
	}
	if err := env.Run(NewCmd, "icon", "set-preset", "wiki", "--icon", "HomeIcon"); err == nil || !strings.Contains(err.Error(), "color") {
		t.Fatalf("--color is required: %v", err)
	}
}

func TestLinkIcons(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := newFake()
	base := appsPath + "/" + grafanaID + "/links/"
	p.answers["GET "+appsPath+"/"+grafanaID+"/links"] = reply(`[{"id":"` + linkA + `","label":"文件","url":"https://d","roles":[],"iconId":null,"iconPreset":null},` +
		`{"id":"` + linkB + `","label":"管理","url":"https://a","roles":["admin"],"iconId":"` + tokenID + `","iconPreset":{"icon":"Settings01Icon","color":"#1C2024","glyphColor":null},"iconGlyph":null},` +
		`{"id":"` + adaID + `","label":"說明","url":"https://h","roles":[],"iconId":"` + tokenID + `","iconPreset":{"icon":"HelpCircleIcon","color":null,"glyphColor":"#C62A36"},"iconGlyph":{"elements":[],"color":"#C62A36"}}]`)
	p.answers["POST "+base+linkA+"/icon"] = reply(`{"ok":true,"iconId":"` + adaID + `"}`)
	p.answers["POST "+base+linkB+"/icon/preset"] = reply(`{"ok":true,"iconId":"` + adaID + `"}`)
	p.answers["POST "+base+linkB+"/icon/remove"] = reply(`{"ok":true}`)
	env := cmdtest.New(t, p, nil)

	dir := t.TempDir()
	webp := filepath.Join(dir, "docs.WEBP")
	if err := os.WriteFile(webp, []byte("RIFF....WEBP"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The link by label; the upload carries the file's own type and the link's icon version.
	if err := env.Run(NewCmd, "links", "icon", "upload", "grafana", "文件", webp); err != nil {
		t.Fatal(err)
	}
	if up := p.sent("POST", base+linkA+"/icon")[0]; up.contentType != "image/webp" || up.ifMatch != "none" || string(up.raw) != "RIFF....WEBP" {
		t.Fatalf("upload: %+v", up)
	}
	// The link by ID.
	if err := env.Run(NewCmd, "links", "icon", "set-preset", "grafana", linkB, "--icon", "Settings02Icon", "--color", "#ffc53d"); err != nil {
		t.Fatal(err)
	}
	if got := p.sent("POST", base+linkB+"/icon/preset")[0]; got.ifMatch != tokenID || got.body["icon"] != "Settings02Icon" || got.body["color"] != "#FFC53D" {
		t.Fatalf("link preset: %+v", got)
	}
	// No background: color null, with or without a glyph color.
	if err := env.Run(NewCmd, "links", "icon", "set-preset", "grafana", "管理", "--icon", "Settings02Icon", "--no-background"); err != nil {
		t.Fatal(err)
	}
	got := p.sent("POST", base+linkB+"/icon/preset")[1].body
	if color, sent := got["color"]; !sent || color != nil {
		t.Fatalf("no background sends color: null: %v", got)
	}
	if glyph, sent := got["glyphColor"]; sent && glyph != nil {
		t.Fatalf("no glyph color: %v", got)
	}
	if err := env.Run(NewCmd, "links", "icon", "set-preset", "grafana", "管理", "--icon", "Settings02Icon", "--no-background", "--glyph-color", "c62a36"); err != nil {
		t.Fatal(err)
	}
	if got := p.sent("POST", base+linkB+"/icon/preset")[2].body; got["glyphColor"] != "#C62A36" {
		t.Fatalf("glyph color: %v", got)
	} else if color, sent := got["color"]; !sent || color != nil {
		t.Fatalf("glyph color keeps color: null: %v", got)
	}
	before := len(p.sent("POST", base+linkB+"/icon/preset"))
	for _, args := range [][]string{
		{"--icon", "HomeIcon"},
		{"--icon", "HomeIcon", "--color", "#FFFFFF", "--no-background"},
		{"--icon", "HomeIcon", "--color", "#FFFFFF", "--glyph-color", "#000000"},
	} {
		if err := env.Run(NewCmd, append([]string{"links", "icon", "set-preset", "grafana", "管理"}, args...)...); err == nil {
			t.Fatalf("%v must be refused", args)
		}
	}
	if len(p.sent("POST", base+linkB+"/icon/preset")) != before {
		t.Fatal("refused flags must not send anything")
	}
	if err := env.Run(NewCmd, "icon", "set-preset", "wiki", "--icon", "HomeIcon", "--no-background"); err == nil {
		t.Fatal("an app icon always has a background")
	}
	if err := env.Run(NewCmd, "links", "icon", "remove", "grafana", "管理", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := p.sent("POST", base+linkB+"/icon/remove"); len(got) != 1 || got[0].ifMatch != tokenID {
		t.Fatalf("remove: %+v", got)
	}
	if err := env.Run(NewCmd, "links", "icon", "remove", "grafana", "文件", "--yes"); err == nil || err.Code != "no_icon" {
		t.Fatalf("a link without an icon: %v", err)
	}
	if err := env.Run(NewCmd, "links", "icon", "upload", "grafana", "nope", webp); err == nil || err.Exit != clierr.ExitNotFound {
		t.Fatalf("unknown link: %v", err)
	}

	// The links table shows each icon.
	env.Factory.Output.Format = "table"
	if err := env.Run(NewCmd, "links", "list", "grafana"); err != nil {
		t.Fatal(err)
	}
	if out := env.Out.String(); !strings.Contains(out, "Settings01Icon #1C2024") || !strings.Contains(out, "HelpCircleIcon, no background, glyph #C62A36") {
		t.Fatalf("links table:\n%s", out)
	}
}

func TestIconSearch(t *testing.T) {
	defer i18n.Set(i18n.English)()
	if n := len(iconCatalog()); n < 4000 {
		t.Fatalf("embedded icon list has %d icons", n)
	}
	found := searchIcons("Server, stack")
	names := map[string]bool{}
	for _, g := range found {
		names[g.Name] = true
		if !strings.Contains(strings.ToLower(g.Name+strings.Join(g.Aliases, "")), "stack") {
			t.Fatalf("%s does not match stack", g.Name)
		}
	}
	if !names["ServerStackIcon"] || names["ServerIcon"] {
		t.Fatalf("server stack: %v", names)
	}
	// Aliases match too: Braces is another name of FirstBracketIcon.
	if !containsIcon(searchIcons("braces"), "FirstBracketIcon") {
		t.Fatal("aliases are searched")
	}
	for in, want := range map[string]string{
		"home-01": "HomeIcon", "home01": "HomeIcon", "Home01Icon": "HomeIcon", "House": "HomeIcon", "house": "HouseIcon",
		"braces": "BracesIcon", "Braces": "FirstBracketIcon", "brackets": "BracketsIcon", "Brackets": "FirstBracketIcon", "ADD": "AddIcon",
	} {
		if got, err := canonicalIcon(in); err != nil || got != want {
			t.Fatalf("canonicalIcon(%q) = %q, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"", "nope", "home-02x"} {
		if _, err := canonicalIcon(in); err == nil {
			t.Fatalf("canonicalIcon(%q) must fail", in)
		}
	}

	env := cmdtest.New(t, newFake(), nil)
	if err := env.Run(NewCmd, "icon", "search", "server", "cog"); err != nil {
		t.Fatal(err)
	}
	if out := env.Out.String(); !strings.Contains(out, `"name": "ServerCogIcon"`) {
		t.Fatalf("search output:\n%s", out)
	}
}

func containsIcon(icons []IconName, name string) bool {
	for _, g := range icons {
		if g.Name == name {
			return true
		}
	}
	return false
}

func TestIconUploadLimitsAndRetry(t *testing.T) {
	defer i18n.Set(i18n.English)()
	waited := []time.Duration{}
	defer func(old func(time.Duration) <-chan time.Time) { iconWait = old }(iconWait)
	iconWait = func(d time.Duration) <-chan time.Time {
		waited = append(waited, d)
		return time.After(0)
	}
	p := newFake()
	path := appsPath + "/" + wikiID + "/icon"
	busy := 2
	p.answers["POST "+path] = func(w http.ResponseWriter, c call) {
		if busy > 0 {
			busy--
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"iconId":"` + linkA + `"}`))
	}
	env := cmdtest.New(t, p, nil)
	dir := t.TempDir()
	png := filepath.Join(dir, "a.png")
	if err := os.WriteFile(png, []byte("\x89PNG\r\n\x1a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Busy twice with Retry-After: 1, then saved; every attempt sends the whole file again.
	if err := env.Run(NewCmd, "icon", "set", "wiki", png); err != nil {
		t.Fatal(err)
	}
	sent := p.sent("POST", path)
	if len(sent) != 3 || len(waited) != 2 || waited[0] != time.Second || string(sent[2].raw) != "\x89PNG\r\n\x1a\n" {
		t.Fatalf("retries: %d sent, waited %v", len(sent), waited)
	}
	// A long wait is a budget: reported, not waited out.
	p.answers["POST "+path] = func(w http.ResponseWriter, _ call) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
	}
	if err := env.Run(NewCmd, "icon", "set", "wiki", png); err == nil || err.Exit != clierr.ExitRateLimited {
		t.Fatalf("budget: %v", err)
	}
	if len(p.sent("POST", path)) != 4 {
		t.Fatal("a 60-second wait is not retried")
	}

	// Over 2 MiB, or not an image type: refused before reading or sending.
	big := filepath.Join(dir, "big.png")
	if err := os.WriteFile(big, make([]byte, maxIconBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := env.Run(NewCmd, "icon", "set", "wiki", big); err == nil || err.Code != "icon_too_large" || err.Exit != clierr.ExitInvalid {
		t.Fatalf("too large: %v", err)
	}
	gif := filepath.Join(dir, "a.gif")
	_ = os.WriteFile(gif, []byte("GIF89a"), 0o600)
	if err := env.Run(NewCmd, "links", "icon", "upload", "grafana", "文件", gif); err == nil || err.Code != "unsupported_icon" {
		t.Fatalf("gif: %v", err)
	}
	if len(p.sent("POST", path)) != 4 {
		t.Fatal("refused files must not be sent")
	}
}
