package site

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/richtext"
)

// Document is a content file: YAML front matter with the API's own field names, followed by
// the body. Keeping the API's names means the server's schema is the only definition of the
// fields; the CLI adds only the body conversion and a few local keys.
//
//	---
//	kind: blog
//	slug: gpu-cluster-upgrade
//	title: Upgrading the GPU cluster
//	tags: [infrastructure]
//	---
//	The cluster now has **eight** nodes…
type Document struct {
	Fields map[string]any
	Body   string
	Format string // markdown, html or plain
	// Dir is the directory local image paths are relative to: the file's own directory, or
	// the working directory for stdin.
	Dir string
}

// localKeys are front-matter keys the CLI consumes instead of sending.
var localKeys = []string{"format", "id", "version", "status", "kind"}

// ParseDocument splits front matter from the body. name is the file name, used to infer the
// body format from its extension when the front matter has no `format`.
func ParseDocument(data []byte, name string) (*Document, error) {
	doc := &Document{Fields: map[string]any{}}
	text := string(bytes.TrimPrefix(data, []byte("\ufeff")))
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if strings.HasPrefix(text, "---\n") {
		end := strings.Index(text[4:], "\n---")
		if end < 0 {
			return nil, clierr.UsageError("%s: front matter starts with --- but never ends", name)
		}
		if err := yaml.Unmarshal([]byte(text[4:4+end]), &doc.Fields); err != nil {
			return nil, clierr.UsageError("%s: front matter: %v", name, err)
		}
		rest := text[4+end+4:]
		doc.Body = strings.TrimPrefix(rest, "\n")
	} else {
		doc.Body = text
	}
	if doc.Fields == nil {
		doc.Fields = map[string]any{}
	}
	doc.Format, _ = doc.Fields["format"].(string)
	if doc.Format == "" {
		switch strings.ToLower(filepath.Ext(name)) {
		case ".html", ".htm":
			doc.Format = "html"
		case ".txt":
			doc.Format = "plain"
		default:
			doc.Format = "markdown"
		}
	}
	return doc, nil
}

// String returns a front-matter field.
func (d *Document) String(key string) string {
	switch v := d.Fields[key].(type) {
	case string:
		return v
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

// Int returns a numeric front-matter field.
func (d *Document) Int(key string) (int, bool) {
	switch v := d.Fields[key].(type) {
	case int:
		return v, true
	case float64:
		return int(v), true
	}
	return 0, false
}

// StoredBody converts the body into the stored format and returns (body, bodyFormat).
func (d *Document) StoredBody() (string, string, error) {
	switch strings.ToLower(d.Format) {
	case "markdown", "md":
		html, err := richtext.MarkdownToHTML([]byte(d.Body))
		return html, "RICH_HTML", err
	case "html":
		return strings.TrimSpace(d.Body), "RICH_HTML", nil
	case "plain", "text":
		return strings.TrimSpace(d.Body), "PLAIN", nil
	}
	return "", "", clierr.UsageError("format must be markdown, html or plain, not %q", d.Format)
}

// APIFields returns the front matter without CLI-only keys.
func (d *Document) APIFields() map[string]any {
	out := make(map[string]any, len(d.Fields))
	for key, value := range d.Fields {
		if !contains(localKeys, key) {
			out[key] = value
		}
	}
	normalizeAuthors(out)
	return out
}

// RenderDocument writes fields and an HTML body back out as a content file, the inverse of
// ParseDocument for `get --export`.
func RenderDocument(fields map[string]any, body, format string) ([]byte, error) {
	front := map[string]any{}
	for key, value := range fields {
		if key != "body" && key != "bodyFormat" {
			front[key] = value
		}
	}
	front["format"] = format
	encoded, err := yaml.Marshal(front)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.WriteString("---\n")
	out.Write(encoded)
	out.WriteString("---\n")
	out.WriteString(body)
	if !strings.HasSuffix(body, "\n") {
		out.WriteString("\n")
	}
	return out.Bytes(), nil
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}
