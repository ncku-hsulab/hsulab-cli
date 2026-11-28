package site

import (
	"strings"
	"testing"
)

func TestDocumentRoundTrip(t *testing.T) {
	doc, err := ParseDocument([]byte("---\nkind: blog\nslug: hello\ntitle: Hello\ntags: [a]\nversion: 3\n---\nSome **bold** text.\n"), "post.md")
	if err != nil {
		t.Fatal(err)
	}
	if doc.Format != "markdown" || doc.String("kind") != "blog" {
		t.Fatalf("%+v", doc)
	}
	if v, ok := doc.Int("version"); !ok || v != 3 {
		t.Fatal("version not read")
	}
	if _, ok := doc.APIFields()["version"]; ok {
		t.Fatal("CLI-only keys must not be sent")
	}
	body, format, err := doc.StoredBody()
	if err != nil || format != "RICH_HTML" || !strings.Contains(body, "<strong>bold</strong>") {
		t.Fatalf("%q %q %v", body, format, err)
	}
	out, err := RenderDocument(map[string]any{"title": "Hello", "id": "x", "body": "dropped"}, "<p>x</p>", "html")
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseDocument(out, "export.html")
	if err != nil || again.String("title") != "Hello" || again.Format != "html" || again.Body != "<p>x</p>\n" || again.String("body") != "" {
		t.Fatalf("round trip: %s", out)
	}
}

func TestKeepWritableConvertsAuthors(t *testing.T) {
	fields := keepWritable(map[string]any{
		"title": "T", "history": []any{}, "authors": []any{
			map[string]any{"displayName": "Alice", "memberId": "m1", "externalName": nil},
			map[string]any{"displayName": "Jane Doe", "memberId": nil, "externalName": "Jane Doe"},
		},
	}, contentUpdateFields)
	if _, ok := fields["history"]; ok {
		t.Fatal("read-only field kept")
	}
	authors := fields["authors"].([]any)
	if authors[0].(map[string]any)["memberId"] != "m1" || authors[1].(map[string]any)["externalName"] != "Jane Doe" || len(authors[0].(map[string]any)) != 2 || authors[0].(map[string]any)["externalName"] != nil {
		t.Fatalf("%v", authors)
	}
	if unknown := unknownKeys(map[string]any{"titel": "x"}, contentCreateFields); len(unknown) != 1 {
		t.Fatal("typo not reported")
	}
}
