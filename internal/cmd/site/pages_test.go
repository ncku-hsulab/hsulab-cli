package site

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
)

// A list that stops at its first page says so on stderr; the JSON has no room for it.
func TestListSaysThatThereAreMorePages(t *testing.T) {
	env := cmdtest.New(t, http.NotFoundHandler(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("cursor") == "" {
			_, _ = io.WriteString(w, `{"items":[{"id":"a"}],"nextCursor":"2"}`)
			return
		}
		_, _ = io.WriteString(w, `{"items":[{"id":"b"}]}`)
	}))
	if err := env.Run(NewCmd, "content", "list"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(env.ErrOut.String(), "--all") || strings.Contains(env.Out.String(), `"b"`) {
		t.Fatalf("stdout %q, stderr %q", env.Out, env.ErrOut)
	}
	if err := env.Run(NewCmd, "content", "list", "--all"); err != nil {
		t.Fatal(err)
	}
	if env.ErrOut.Len() != 0 || !strings.Contains(env.Out.String(), `"b"`) {
		t.Fatalf("stdout %q, stderr %q", env.Out, env.ErrOut)
	}
}
