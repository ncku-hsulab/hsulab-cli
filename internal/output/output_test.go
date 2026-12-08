package output

import (
	"bytes"
	"strings"
	"testing"

	"github.com/mattn/go-runewidth"

	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

func TestFormats(t *testing.T) {
	value := map[string]any{"routes": []map[string]any{{"hostname": "a.apps"}, {"hostname": "b.apps"}}}
	cases := []struct {
		opts Options
		tty  bool
		want string
	}{
		{Options{}, false, `"hostname": "a.apps"`},
		{Options{}, true, "HOST"},
		{Options{Format: "yaml"}, true, "- hostname: a.apps"},
		{Options{JQ: ".routes[].hostname"}, true, "a.apps\nb.apps\n"},
	}
	for _, c := range cases {
		streams, _, out, _ := iostreams.Test()
		streams.SetTTY(c.tty)
		p, err := New(streams, c.opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Print(value, func(tb *Table) { tb.Header("HOST"); tb.Row("a.apps") }); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), c.want) {
			t.Errorf("%+v tty=%v: want %q in %q", c.opts, c.tty, c.want, out.String())
		}
	}
	streams, _, _, _ := iostreams.Test()
	if _, err := New(streams, Options{Format: "xml"}); err == nil {
		t.Error("unknown format accepted")
	}
	if _, err := New(streams, Options{Format: "table", JQ: "."}); err == nil {
		t.Error("--jq with --output table accepted")
	}
}

func TestTableAlignsWideCharacters(t *testing.T) {
	var out strings.Builder
	tb := &Table{}
	tb.Header("SLUG", "NAME", "TYPE")
	tb.Row("proxmox-sso", "Proxmox 登入", "OIDC")
	tb.Row("route-example", "範例應用", "FORWARD_AUTH")
	tb.Row("nas", "NAS", "OIDC")
	if err := tb.render(&out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	// Every TYPE cell starts at the same display column.
	want := -1
	for _, line := range lines {
		col := strings.LastIndex(line, "  ")
		got := runewidth.StringWidth(line[:col+2])
		if want == -1 {
			want = got
		} else if got != want {
			t.Fatalf("misaligned: %q starts its last column at %d, want %d\n%s", line, got, want, out.String())
		}
	}
}

func TestTableStripsControlSequences(t *testing.T) {
	var out bytes.Buffer
	tbl := &Table{}
	tbl.Header("NAME", "NOTE")
	tbl.Row("evil\x1b]0;pwned\x07\x1b[2J", "line\nbreak\u202eabc")
	tbl.Field("Name", "a\x9b31mb")
	if err := tbl.render(&out); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, bad := range []string{"\x1b", "\x07", "\x9b", "\u202e", "line\nbreak"} {
		if strings.Contains(got, bad) {
			t.Fatalf("%q left in %q", bad, got)
		}
	}
	if !strings.Contains(got, "line break") || !strings.Contains(got, "evil�]0;pwned") {
		t.Fatalf("text around control characters is kept: %q", got)
	}
	if Sanitize("plain 中文 text", false) != "plain 中文 text" || Sanitize("a\nb\tc\x1b", true) != "a\nb\tc�" {
		t.Fatal("Sanitize")
	}
}
