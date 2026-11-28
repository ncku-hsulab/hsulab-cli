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
	Kind    string `json:"kind"` // element, attribute, style, link, limit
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
		for i, n := range nodes {
			s.walk(n, nodePath("", n, i), &r, &text)
		}
		r.TextChars = utf8.RuneCountInString(strings.TrimSpace(text.String()))
		if r.TextChars == 0 && !containsElement(nodes, "hr") {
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
	}
	index := map[string]int{}
	for child := n.FirstChild; child != nil; child = child.NextSibling {
		position := 0
		if child.Type == html.ElementNode {
			position = index[child.Data]
			index[child.Data]++
		}
		s.walk(child, nodePath(path, child, position), r, text)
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
