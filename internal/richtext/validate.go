package richtext

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// Problem is one thing the server would remove or refuse.
type Problem struct {
	Kind    string `json:"kind"` // element, attribute, style, link, image, limit
	Name    string `json:"name"`
	Path    string `json:"path,omitempty"`
	Message string `json:"message"`
}

// Report is the result of validating one body.
type Report struct {
	OK            bool      `json:"ok"`
	Format        string    `json:"format"`
	SchemaVersion string    `json:"schemaVersion"`
	Characters    int       `json:"characters"`
	TextChars     int       `json:"textCharacters"`
	Problems      []Problem `json:"problems"`
	// Warnings are accepted for drafts but refused later, such as images without alt text,
	// which block publishing.
	Warnings []Problem `json:"warnings,omitempty"`
}

// Validate checks body in the given stored format (RICH_HTML or PLAIN).
func (s *Schema) Validate(body, format string) Report {
	r := Report{Format: format, SchemaVersion: s.Version, Characters: utf8.RuneCountInString(body), Problems: []Problem{}}
	switch format {
	case "PLAIN":
		text := strings.TrimSpace(body)
		r.TextChars = utf8.RuneCountInString(text)
		if text == "" {
			r.add("limit", "empty", "", "a plain-text body must not be empty")
		}
		if s.Limits.PlainChars > 0 && r.TextChars > s.Limits.PlainChars {
			r.add("limit", "plainChars", "", fmt.Sprintf("plain text is %d characters; the limit is %d", r.TextChars, s.Limits.PlainChars))
		}
	case "RICH_HTML":
		if s.Limits.BodyChars > 0 && r.Characters > s.Limits.BodyChars {
			r.add("limit", "bodyChars", "", fmt.Sprintf("HTML is %d characters; the limit is %d", r.Characters, s.Limits.BodyChars))
		}
		nodes, err := html.ParseFragment(strings.NewReader(body), &html.Node{Type: html.ElementNode, DataAtom: atom.Body, Data: "body"})
		if err != nil {
			r.add("element", "document", "", "cannot parse HTML: "+err.Error())
			break
		}
		var text strings.Builder
		top := map[string]int{}
		for _, n := range nodes {
			s.walk(n, nodePath("", n, siblingIndex(top, n)), &r, &text)
		}
		r.TextChars = utf8.RuneCountInString(strings.TrimSpace(text.String()))
		// An image counts as content: a body may be a single figure.
		if r.TextChars == 0 && !containsElement(nodes, "hr") && !containsElement(nodes, "img") {
			r.add("limit", "empty", "", "the body has no readable text")
		}
		if s.Limits.PlainChars > 0 && r.TextChars > s.Limits.PlainChars {
			r.add("limit", "plainChars", "", fmt.Sprintf("readable text is %d characters; the limit is %d", r.TextChars, s.Limits.PlainChars))
		}
	default:
		r.add("format", format, "", "format must be RICH_HTML or PLAIN")
	}
	r.OK = len(r.Problems) == 0
	return r
}

func (r *Report) add(kind, name, path, message string) {
	r.Problems = append(r.Problems, Problem{Kind: kind, Name: name, Path: path, Message: message})
}

func (s *Schema) walk(n *html.Node, path string, r *Report, text *strings.Builder) {
	switch n.Type {
	case html.TextNode:
		text.WriteString(n.Data)
		return
	case html.CommentNode:
		r.add("element", "#comment", path, "comments are removed")
		return
	case html.ElementNode:
	default:
		return
	}
	rule, allowed := s.Tags[n.Data]
	if !allowed {
		r.add("element", n.Data, path, fmt.Sprintf("<%s> is not allowed; allowed elements: %s", n.Data, strings.Join(s.TagNames(), ", ")))
	} else {
		s.checkAttributes(n, rule, path, r)
		if n.Data == "img" {
			s.checkImage(n, path, r)
		}
	}
	index := map[string]int{}
	for child := n.FirstChild; child != nil; child = child.NextSibling {
		s.walk(child, nodePath(path, child, siblingIndex(index, child)), r, text)
	}
}

func (s *Schema) checkAttributes(n *html.Node, rule TagRule, path string, r *Report) {
	for _, attr := range n.Attr {
		name := strings.ToLower(attr.Key)
		if attr.Namespace != "" || (!slices.Contains(rule.Attributes, name) && !slices.Contains(s.GlobalAttributes, name)) {
			hint := ""
			if name == "class" {
				hint = " (classes are stripped; use data-* attributes from the schema)"
			} else if strings.HasPrefix(name, "on") {
				hint = " (event handlers are never allowed)"
			}
			r.add("attribute", name, path, fmt.Sprintf("attribute %q is not allowed on <%s>%s", name, n.Data, hint))
			continue
		}
		switch name {
		case "style":
			s.checkStyle(attr.Val, path, r)
		case "href":
			if problem := s.checkLink(attr.Val); problem != "" {
				r.add("link", attr.Val, path, problem)
			}
		case "type":
			if n.Data == "input" && !slices.Contains(s.InputTypes, strings.ToLower(attr.Val)) {
				r.add("attribute", "type", path, fmt.Sprintf("input type %q is not allowed (allowed: %s)", attr.Val, strings.Join(s.InputTypes, ", ")))
			}
		}
	}
}

// checkImage mirrors the website's image rule: the src must be an upload's URL, alt text has a
// length limit, and an image without alt text can be saved but not published.
func (s *Schema) checkImage(n *html.Node, path string, r *Report) {
	src := attr(n, "src")
	switch s.ClassifySrc(src) {
	case SrcExternal:
		kind := "external URLs"
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(src)), "data:") {
			kind = "data: URLs"
		}
		r.add("image", truncate(src, 200), path, kind+" are not allowed as images; download the image, save it next to the content file and reference the file (the CLI uploads it)")
	case SrcLocal:
		if strings.TrimSpace(src) == "" {
			r.add("image", "", path, "an image needs a src")
		} else {
			r.add("image", truncate(src, 200), path, "a local file must be uploaded first; `hsulab site content|publication create|update` uploads it and rewrites the src")
		}
	}
	alt := strings.Join(strings.Fields(attr(n, "alt")), " ")
	if count := utf8.RuneCountInString(alt); count > s.Images.AltChars {
		r.add("attribute", "alt", path, fmt.Sprintf("alt text is %d characters; the limit is %d", count, s.Images.AltChars))
	}
	if alt == "" && s.Images.AltRequiredToPublish {
		r.Warnings = append(r.Warnings, Problem{
			Kind: "image", Name: truncate(src, 200), Path: path,
			Message: "no alt text: allowed in a draft, but publishing is refused until every image has one",
		})
	}
}

func truncate(value string, limit int) string {
	if utf8.RuneCountInString(value) <= limit {
		return value
	}
	return string([]rune(value)[:limit])
}

func (s *Schema) checkStyle(style, path string, r *Report) {
	for _, declaration := range strings.Split(style, ";") {
		property, value, ok := strings.Cut(declaration, ":")
		if !ok {
			if strings.TrimSpace(declaration) != "" {
				r.add("style", strings.TrimSpace(declaration), path, "malformed style declaration")
			}
			continue
		}
		property = strings.ToLower(strings.TrimSpace(property))
		value = strings.TrimSpace(value)
		rule, allowed := s.StyleProperties[property]
		if !allowed {
			r.add("style", property, path, fmt.Sprintf("style property %q is not allowed (allowed: color, background-color, text-align)", property))
			continue
		}
		switch {
		case len(rule.Values) > 0 && !slices.Contains(rule.Values, strings.ToLower(value)):
			r.add("style", property, path, fmt.Sprintf("%s: %q is not one of %s", property, value, strings.Join(rule.Values, ", ")))
		case s.styleMatchers[property] != nil && !s.styleMatchers[property].MatchString(value):
			r.add("style", property, path, fmt.Sprintf("%s: %q is not an allowed value (%s)", property, value, rule.Notes))
		}
	}
}

// checkLink mirrors the website's link rule; it returns "" when href is allowed.
func (s *Schema) checkLink(href string) string {
	for _, r := range href {
		if r == '\\' || r < 0x21 || r == 0x7f {
			return "href contains a backslash, whitespace or control character"
		}
	}
	switch {
	case href == "":
		return "href is empty"
	case strings.HasPrefix(href, "#"):
		if s.Link.Fragment {
			return ""
		}
	case strings.HasPrefix(href, "//"):
		return "protocol-relative links (//host) are not allowed"
	case strings.HasPrefix(href, "/"):
		if s.Link.Relative {
			return ""
		}
	default:
		scheme, _, found := strings.Cut(href, ":")
		if found && slices.Contains(s.Link.Protocols, strings.ToLower(scheme)+":") {
			return ""
		}
	}
	return fmt.Sprintf("href %q must start with #, a single /, or one of %s", href, strings.Join(s.Link.Protocols, " "))
}

// siblingIndex counts elements by name among siblings, so paths read like the website's
// (p[2] is the second <p>).
func siblingIndex(seen map[string]int, n *html.Node) int {
	if n.Type != html.ElementNode {
		return 0
	}
	at := seen[n.Data]
	seen[n.Data]++
	return at
}

func nodePath(parent string, n *html.Node, position int) string {
	if n.Type != html.ElementNode {
		return parent
	}
	segment := fmt.Sprintf("%s[%d]", n.Data, position+1)
	if parent == "" {
		return segment
	}
	return parent + "/" + segment
}

func containsElement(nodes []*html.Node, name string) bool {
	for _, n := range nodes {
		if n.Type == html.ElementNode && n.Data == name {
			return true
		}
		var children []*html.Node
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			children = append(children, c)
		}
		if containsElement(children, name) {
			return true
		}
	}
	return false
}
