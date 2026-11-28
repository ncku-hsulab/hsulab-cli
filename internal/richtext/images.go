package richtext

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// SrcKind classifies an image src.
type SrcKind int

const (
	// SrcMedia is an uploaded image (/media/content/<id>), stored as it is.
	SrcMedia SrcKind = iota
	// SrcExternal is any URL with a scheme (https:, data:, …) or a protocol-relative //host
	// URL; the website refuses these.
	SrcExternal
	// SrcLocal is anything else: a path to a local file the CLI uploads first.
	SrcLocal
)

var schemePrefix = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*:`)

// ClassifySrc tells uploaded images, external URLs and local file paths apart. A Windows
// drive path (C:\fig.png) counts as local.
func (s *Schema) ClassifySrc(src string) SrcKind {
	src = strings.TrimSpace(src)
	switch {
	case s.IsMediaSrc(src):
		return SrcMedia
	case strings.HasPrefix(src, "//"):
		return SrcExternal
	case isDrivePath(src):
		return SrcLocal
	case schemePrefix.MatchString(src):
		return SrcExternal
	}
	return SrcLocal
}

// IsMediaSrc reports whether src is exactly an uploaded image URL.
func (s *Schema) IsMediaSrc(src string) bool {
	return s.imageSrc != nil && s.imageSrc.MatchString(strings.TrimSpace(src))
}

// isDrivePath matches a Windows drive path, C:\ or C:/, also as Markdown percent-encodes the
// backslash (C:%5C).
func isDrivePath(src string) bool {
	if len(src) < 3 || src[1] != ':' || !isLetter(src[0]) {
		return false
	}
	return src[2] == '\\' || src[2] == '/' || strings.HasPrefix(strings.ToUpper(src[2:]), "%5C")
}

func isLetter(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }

// Image is one <img> in a body, in document order.
type Image struct {
	Position int    `json:"position"` // 1-based, as in the website's alt_required details
	Path     string `json:"path"`     // element path, as in validation problems
	Src      string `json:"src"`
	Alt      string `json:"alt"`
}

// Replacement is the new src (and stored size) of a rewritten image.
type Replacement struct {
	Src    string
	Width  int
	Height int
}

// Images lists the images of an HTML body.
func Images(body string) ([]Image, error) {
	var images []Image
	_, err := eachImage(body, func(n *html.Node, img Image) { images = append(images, img) })
	return images, err
}

// RewriteImages replaces the src (and width/height) of every image for which replace returns
// true and returns the re-serialized body. The body is returned unchanged when nothing is
// replaced.
func RewriteImages(body string, replace func(Image) (Replacement, bool)) (string, error) {
	changed := false
	nodes, err := eachImage(body, func(n *html.Node, img Image) {
		r, ok := replace(img)
		if !ok {
			return
		}
		changed = true
		setAttr(n, "src", r.Src)
		if r.Width > 0 && r.Height > 0 {
			setAttr(n, "width", strconv.Itoa(r.Width))
			setAttr(n, "height", strconv.Itoa(r.Height))
		}
	})
	if err != nil || !changed {
		return body, err
	}
	var out bytes.Buffer
	for _, n := range nodes {
		if err := html.Render(&out, n); err != nil {
			return "", err
		}
	}
	return out.String(), nil
}

func eachImage(body string, visit func(*html.Node, Image)) ([]*html.Node, error) {
	nodes, err := html.ParseFragment(strings.NewReader(body), &html.Node{Type: html.ElementNode, DataAtom: atom.Body, Data: "body"})
	if err != nil {
		return nil, err
	}
	position := 0
	var walk func(n *html.Node, path string)
	walk = func(n *html.Node, path string) {
		if n.Type == html.ElementNode && n.Data == "img" {
			position++
			visit(n, Image{Position: position, Path: path, Src: attr(n, "src"), Alt: attr(n, "alt")})
		}
		index := map[string]int{}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child, nodePath(path, child, siblingIndex(index, child)))
		}
	}
	top := map[string]int{}
	for _, n := range nodes {
		walk(n, nodePath("", n, siblingIndex(top, n)))
	}
	return nodes, nil
}
