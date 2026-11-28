package richtext

import (
	"bytes"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/renderer/html"
	xhtml "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// markdown converts CommonMark + GitHub tables, strikethrough and task lists. Raw HTML passes
// through so authors can use allowed elements Markdown cannot express; validation then
// reports anything the website would remove.
var markdown = goldmark.New(
	goldmark.WithExtensions(
		extension.NewTable(extension.WithTableCellAlignMethod(extension.TableCellAlignStyle)),
		extension.Strikethrough,
		extension.TaskList,
	),
	goldmark.WithRendererOptions(html.WithUnsafe()),
)

// MarkdownToHTML renders Markdown and rewrites the result into the editor's stored shapes:
// task lists become Tiptap taskList/taskItem markup and code-block languages move from
// class="language-x" to data-language. Images lose their title (the website keeps only src,
// alt, width and height) and a paragraph holding only images is unwrapped, since images are
// blocks in the editor.
func MarkdownToHTML(source []byte) (string, error) {
	var rendered bytes.Buffer
	if err := markdown.Convert(source, &rendered); err != nil {
		return "", err
	}
	body := &xhtml.Node{Type: xhtml.ElementNode, DataAtom: atom.Body, Data: "body"}
	nodes, err := xhtml.ParseFragment(&rendered, body)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	for _, n := range unwrapImageParagraphs(nodes) {
		normalize(n)
		if err := xhtml.Render(&out, n); err != nil {
			return "", err
		}
	}
	return strings.TrimSpace(out.String()), nil
}

func normalize(n *xhtml.Node) {
	if n.Type == xhtml.ElementNode {
		switch n.Data {
		case "ul":
			if isTaskList(n) {
				setAttr(n, "data-type", "taskList")
			}
		case "li":
			convertTaskItem(n)
		case "code":
			if lang := languageClass(n); lang != "" {
				removeAttr(n, "class")
				setAttr(n, "data-language", lang)
			}
		case "img":
			removeAttr(n, "title")
		case "ol":
			if start := attr(n, "start"); start != "" {
				removeAttr(n, "start")
				setAttr(n, "data-start", start)
			}
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		normalize(c)
	}
}

// unwrapImageParagraphs replaces each top-level <p> that holds only images (and whitespace)
// with those images.
func unwrapImageParagraphs(nodes []*xhtml.Node) []*xhtml.Node {
	out := make([]*xhtml.Node, 0, len(nodes))
	for _, n := range nodes {
		if !onlyImages(n) {
			out = append(out, n)
			continue
		}
		for c := n.FirstChild; c != nil; {
			next := c.NextSibling
			n.RemoveChild(c)
			if c.Type == xhtml.ElementNode && c.Data == "img" {
				out = append(out, c)
			}
			c = next
		}
	}
	return out
}

func onlyImages(n *xhtml.Node) bool {
	if n.Type != xhtml.ElementNode || n.Data != "p" || n.FirstChild == nil {
		return false
	}
	images := 0
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		switch {
		case c.Type == xhtml.ElementNode && c.Data == "img":
			images++
		case c.Type == xhtml.TextNode && strings.TrimSpace(c.Data) == "":
		case c.Type == xhtml.ElementNode && c.Data == "br":
		default:
			return false
		}
	}
	return images > 0
}

func isTaskList(ul *xhtml.Node) bool {
	for li := ul.FirstChild; li != nil; li = li.NextSibling {
		if li.Type == xhtml.ElementNode && li.Data == "li" && taskCheckbox(li) != nil {
			return true
		}
	}
	return false
}

// taskCheckbox finds goldmark's leading checkbox in a list item (directly or inside <p>).
func taskCheckbox(li *xhtml.Node) *xhtml.Node {
	first := firstElement(li)
	if first != nil && first.Data == "p" {
		first = firstElement(first)
	}
	if first != nil && first.Data == "input" && attr(first, "type") == "checkbox" {
		return first
	}
	return nil
}

func convertTaskItem(li *xhtml.Node) {
	box := taskCheckbox(li)
	if box == nil {
		return
	}
	checked := "false"
	if hasAttr(box, "checked") {
		checked = "true"
	}
	parent := box.Parent
	parent.RemoveChild(box)
	// Drop the space goldmark leaves after the box.
	if t := parent.FirstChild; t != nil && t.Type == xhtml.TextNode {
		t.Data = strings.TrimLeft(t.Data, " ")
	}
	setAttr(li, "data-type", "taskItem")
	setAttr(li, "data-checked", checked)
	// Tiptap task items hold block content; wrap bare inline content in a paragraph.
	if parent == li && (firstElement(li) == nil || !isBlock(firstElement(li).Data)) {
		p := &xhtml.Node{Type: xhtml.ElementNode, Data: "p", DataAtom: atom.P}
		for c := li.FirstChild; c != nil; {
			next := c.NextSibling
			if c.Type == xhtml.ElementNode && isBlock(c.Data) {
				break
			}
			li.RemoveChild(c)
			p.AppendChild(c)
			c = next
		}
		li.InsertBefore(p, li.FirstChild)
	}
}

func isBlock(name string) bool {
	switch name {
	case "p", "ul", "ol", "pre", "blockquote", "table", "h1", "h2", "h3", "h4", "div", "hr":
		return true
	}
	return false
}

func languageClass(n *xhtml.Node) string {
	for _, class := range strings.Fields(attr(n, "class")) {
		if lang, ok := strings.CutPrefix(class, "language-"); ok {
			return lang
		}
	}
	return ""
}

func firstElement(n *xhtml.Node) *xhtml.Node {
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == xhtml.ElementNode {
			return c
		}
		if c.Type == xhtml.TextNode && strings.TrimSpace(c.Data) != "" {
			return nil
		}
	}
	return nil
}

func attr(n *xhtml.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

func hasAttr(n *xhtml.Node, key string) bool {
	for _, a := range n.Attr {
		if a.Key == key {
			return true
		}
	}
	return false
}

func setAttr(n *xhtml.Node, key, value string) {
	for i := range n.Attr {
		if n.Attr[i].Key == key {
			n.Attr[i].Val = value
			return
		}
	}
	n.Attr = append(n.Attr, xhtml.Attribute{Key: key, Val: value})
}

func removeAttr(n *xhtml.Node, key string) {
	kept := n.Attr[:0]
	for _, a := range n.Attr {
		if a.Key != key {
			kept = append(kept, a)
		}
	}
	n.Attr = kept
}
