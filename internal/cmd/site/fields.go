package site

import (
	"reflect"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/api/site"
)

// writable lists the JSON field names of a generated request type, so the CLI filters what it
// sends by the website's own contract instead of a hand-maintained list.
func writable(template any) map[string]bool {
	fields := map[string]bool{}
	t := reflect.TypeOf(template)
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			fields[name] = true
		}
	}
	return fields
}

var (
	contentUpdateFields     = writable(site.ContentUpdate{})
	contentCreateFields     = writable(site.ContentCreate{})
	publicationUpdateFields = writable(site.PublicationUpdate{})
	publicationCreateFields = writable(site.PublicationCreate{})
)

// keepWritable returns the subset of fields allowed by the request type, converting the read
// shape of authors ({displayName, memberId, externalName}) into the write shape.
func keepWritable(fields map[string]any, allowed map[string]bool) map[string]any {
	out := make(map[string]any, len(fields))
	for key, value := range fields {
		if !allowed[key] {
			continue
		}
		if key == "authors" {
			value = writeAuthors(value)
		}
		out[key] = value
	}
	return out
}

func writeAuthors(value any) any {
	list, ok := value.([]any)
	if !ok {
		return value
	}
	authors := make([]any, 0, len(list))
	for _, entry := range list {
		author, ok := entry.(map[string]any)
		if !ok {
			authors = append(authors, entry)
			continue
		}
		// The API wants both keys, one of them null.
		if id, _ := author["memberId"].(string); id != "" {
			authors = append(authors, map[string]any{"memberId": id, "externalName": nil})
			continue
		}
		name, _ := author["externalName"].(string)
		if name == "" {
			name, _ = author["displayName"].(string)
		}
		authors = append(authors, map[string]any{"memberId": nil, "externalName": name})
	}
	return authors
}

// normalizeAuthors converts a file's authors (either key alone) into the write shape.
func normalizeAuthors(fields map[string]any) {
	if authors, ok := fields["authors"]; ok {
		fields["authors"] = writeAuthors(authors)
	}
}

// unknownKeys reports front-matter keys the API does not accept, so typos fail loudly
// instead of being dropped.
func unknownKeys(fields map[string]any, allowed map[string]bool) []string {
	var unknown []string
	for key := range fields {
		if !allowed[key] {
			unknown = append(unknown, key)
		}
	}
	return unknown
}
