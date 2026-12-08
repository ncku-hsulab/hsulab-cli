package application

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	// Grafana has an icon: its ID is the version. Unknown names go as given.
	p.answers["POST "+appsPath+"/"+grafanaID+"/icon/preset"] = func(w http.ResponseWriter, _ call) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"unknown_icon"}`))
	}
	err := env.Run(NewCmd, "icon", "set-preset", "grafana", "--icon", "NoSuchThingIcon", "--color", "#1D5FD1")
	if err == nil || err.Code != "unknown_icon" || !strings.Contains(err.Hint, "hsulab app icon search") {
		t.Fatalf("unknown icon: %+v", err)
	}
	if got := p.sent("POST", appsPath+"/"+grafanaID+"/icon/preset")[0]; got.ifMatch != tokenID || got.body["icon"] != "NoSuchThingIcon" {
		t.Fatalf("version and name: %+v", got)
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
		`{"id":"` + adaID + `","label":"說明","url":"https://h","roles":[],"iconId":"` + tokenID + `","iconPreset":{"icon":"Help01Icon","color":null,"glyphColor":"#C62A36"},"iconGlyph":{"elements":[],"color":"#C62A36"}}]`)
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
	if got := p.sent("POST", base+linkB+"/icon/preset")[1].body; got["color"] != nil || got["glyphColor"] != nil || len(got) < 2 {
		t.Fatalf("no background: %v", got)
	}
	if err := env.Run(NewCmd, "links", "icon", "set-preset", "grafana", "管理", "--icon", "Settings02Icon", "--no-background", "--glyph-color", "c62a36"); err != nil {
		t.Fatal(err)
	}
	if got := p.sent("POST", base+linkB+"/icon/preset")[2].body; got["color"] != nil || got["glyphColor"] != "#C62A36" {
		t.Fatalf("glyph color: %v", got)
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
	if out := env.Out.String(); !strings.Contains(out, "Settings01Icon #1C2024") || !strings.Contains(out, "Help01Icon, no background, glyph #C62A36") {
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
	if canonicalIcon("home-01") != "home-01" || canonicalIcon("home01") != "Home01Icon" || canonicalIcon("Home01Icon") != "Home01Icon" {
		t.Fatal("canonical names")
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
