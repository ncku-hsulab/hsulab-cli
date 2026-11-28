package output

import (
	"strings"
	"testing"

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
