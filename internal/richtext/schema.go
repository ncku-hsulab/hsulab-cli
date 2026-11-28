// Package richtext knows the website's stored rich-text format: a strict HTML subset that the
// editor (Tiptap) produces and the server sanitiser accepts. It validates documents locally,
// before they reach the server, and converts Markdown into that subset.
//
// The rules come from the website's machine-readable schema (GET /api/v1/rich-text/schema).
// schema.json is the copy embedded at build time; the server remains the final authority and
// `hsulab site validate --remote` asks it directly.
package richtext

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

//go:embed schema.json
var embeddedSchema []byte

// Schema is the website's rich-text allowlist.
type Schema struct {
	Version          string                   `json:"version"`
	Formats          []string                 `json:"formats"`
	Tags             map[string]TagRule       `json:"tags"`
	GlobalAttributes []string                 `json:"globalAttributes"`
	StyleProperties  map[string]StyleProperty `json:"styleProperties"`
	Link             LinkRule                 `json:"link"`
	InputTypes       []string                 `json:"inputTypes"`
	Images           ImageRule                `json:"images"`
	Limits           Limits                   `json:"limits"`
	Tiptap           struct {
		Nodes []string `json:"nodes"`
		Marks []string `json:"marks"`
	} `json:"tiptap"`

	styleMatchers map[string]*regexp.Regexp
	imageSrc      *regexp.Regexp
}

// ImageRule describes images in bodies: uploads only, referenced by the URL the upload
// returned.
type ImageRule struct {
	SrcPattern           string            `json:"srcPattern"`
	Upload               ImageUpload       `json:"upload"`
	AltChars             int               `json:"altChars"`
	AltRequiredToPublish bool              `json:"altRequiredToPublish"`
	Notes                map[string]string `json:"notes"`
}

// ImageUpload is the upload endpoint and its limits.
type ImageUpload struct {
	Path     string   `json:"path"`
	Field    string   `json:"field"`
	MaxBytes int64    `json:"maxBytes"`
	MaxEdge  int      `json:"maxEdge"`
	Formats  []string `json:"formats"`
}

// Fallbacks for a schema that predates images.
const (
	defaultImageSrcPattern = `^/media/content/(c[a-z0-9]{24})$`
	defaultUploadPath      = "/api/v1/media"
	defaultUploadField     = "file"
	defaultUploadMaxBytes  = 8 << 20
	defaultAltChars        = 300
)

var defaultImageFormats = []string{"jpeg", "png", "webp", "gif", "heic", "avif"}

// TagRule lists the attributes an element uses.
type TagRule struct {
	Attributes []string `json:"attributes"`
	Notes      string   `json:"notes"`
}

// StyleProperty constrains one inline style property, by pattern or by value list.
type StyleProperty struct {
	Pattern string   `json:"pattern,omitempty"`
	Flags   string   `json:"flags,omitempty"`
	Values  []string `json:"values,omitempty"`
	Notes   string   `json:"notes"`
}

// LinkRule constrains href values.
type LinkRule struct {
	Protocols []string `json:"protocols"`
	Relative  bool     `json:"relative"`
	Fragment  bool     `json:"fragment"`
	Notes     string   `json:"notes"`
}

// Limits are size limits in characters.
type Limits struct {
	BodyChars  int `json:"bodyChars"`
	PlainChars int `json:"plainChars"`
}

// Embedded returns the schema compiled into this binary.
func Embedded() (*Schema, error) { return Parse(embeddedSchema) }

// EmbeddedJSON returns the raw embedded schema.
func EmbeddedJSON() []byte { return embeddedSchema }

// Parse decodes and compiles a schema document.
func Parse(data []byte) (*Schema, error) {
	s := &Schema{}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("decode rich-text schema: %w", err)
	}
	if len(s.Tags) == 0 {
		return nil, errors.New("rich-text schema has no tags")
	}
	s.styleMatchers = map[string]*regexp.Regexp{}
	for name, prop := range s.StyleProperties {
		if prop.Pattern == "" {
			continue
		}
		prefix := ""
		if strings.Contains(prop.Flags, "i") {
			prefix = "(?i)"
		}
		re, err := regexp.Compile(prefix + prop.Pattern)
		if err != nil {
			return nil, fmt.Errorf("style %s: %w", name, err)
		}
		s.styleMatchers[name] = re
	}
	img := &s.Images
	if img.SrcPattern == "" {
		img.SrcPattern = defaultImageSrcPattern
	}
	if img.Upload.Path == "" {
		img.Upload.Path = defaultUploadPath
	}
	if img.Upload.Field == "" {
		img.Upload.Field = defaultUploadField
	}
	if img.Upload.MaxBytes <= 0 {
		img.Upload.MaxBytes = defaultUploadMaxBytes
	}
	if len(img.Upload.Formats) == 0 {
		img.Upload.Formats = defaultImageFormats
	}
	if img.AltChars <= 0 {
		img.AltChars = defaultAltChars
	}
	re, err := regexp.Compile(img.SrcPattern)
	if err != nil {
		return nil, fmt.Errorf("image src pattern: %w", err)
	}
	s.imageSrc = re
	return s, nil
}

// TagNames lists allowed elements, sorted.
func (s *Schema) TagNames() []string {
	names := make([]string, 0, len(s.Tags))
	for name := range s.Tags {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
