package richtext

import (
	"strings"
	"testing"
)

func schema(t *testing.T) *Schema {
	t.Helper()
	s, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func kinds(r Report) []string {
	out := make([]string, 0, len(r.Problems))
	for _, p := range r.Problems {
		out = append(out, p.Kind+":"+p.Name)
	}
	return out
}

func TestValidateAcceptsEditorMarkup(t *testing.T) {
	body := `<h2>Results</h2><p style="text-align: center">See <a href="/publications">papers</a> and <a href="https://example.org">this</a>.</p>` +
		`<ul data-type="taskList"><li data-type="taskItem" data-checked="true"><p>done</p></li></ul>` +
		`<pre><code data-language="go">fmt.Println()</code></pre><table><tbody><tr><td colspan="2">x</td></tr></tbody></table>`
	if r := schema(t).Validate(body, "RICH_HTML"); !r.OK {
		t.Fatalf("expected ok, got %v", kinds(r))
	}
}

func TestValidateReportsWhatTheServerRemoves(t *testing.T) {
	cases := map[string]string{
		`<p>x<script>alert(1)</script></p>`:                                      "element:script",
		`<p onclick="x()">x</p>`:                                                 "attribute:onclick",
		`<p class="lead">x</p>`:                                                  "attribute:class",
		`<p>x</p><img src="/a.png" alt="a">`:                                     "image:/a.png",
		`<p>x</p><img src="https://example.org/a.png" alt="a">`:                  "image:https://example.org/a.png",
		`<p>x</p><img src="data:image/png;base64,AA" alt="a">`:                   "image:data:image/png;base64,AA",
		`<p>x</p><img src="/media/content/cabcdefghijklmnopqrstuvwx" title="t">`: "attribute:title",
		`<p src="/media/content/cabcdefghijklmnopqrstuvwx">x</p>`:                "attribute:src",
		`<p><a href="javascript:alert(1)">x</a></p>`:                             "link:javascript:alert(1)",
		`<p><a href="//evil.example">x</a></p>`:                                  "link://evil.example",
		`<p style="position: fixed">x</p>`:                                       "style:position",
		`<p style="color: url(x)">x</p>`:                                         "style:color",
		`<h5>x</h5>`:                                                             "element:h5",
		`<p>x<!-- note --></p>`:                                                  "element:#comment",
		`<p><input type="text"></p><p>x</p>`:                                     "attribute:type",
	}
	for body, want := range cases {
		r := schema(t).Validate(body, "RICH_HTML")
		if r.OK || !strings.Contains(strings.Join(kinds(r), " "), want) {
			t.Errorf("%s: want %s, got %v", body, want, kinds(r))
		}
	}
}

func TestValidateLimits(t *testing.T) {
	s := schema(t)
	if r := s.Validate("   ", "PLAIN"); r.OK {
		t.Fatal("empty plain body accepted")
	}
	if r := s.Validate("<p>"+strings.Repeat("a", s.Limits.PlainChars+1)+"</p>", "RICH_HTML"); r.OK {
		t.Fatal("over-long text accepted")
	}
	if r := s.Validate("<p></p>", "RICH_HTML"); r.OK {
		t.Fatal("body without text accepted")
	}
}

func TestMarkdownProducesValidStoredHTML(t *testing.T) {
	source := "## Title\n\nSome *em* and **strong** and ~~gone~~ [link](https://example.org).\n\n" +
		"- [x] done\n- [ ] todo\n\n```python\nprint(1)\n```\n\n| a | b |\n|:-|-:|\n| 1 | 2 |\n\n3. three\n4. four\n"
	got, err := MarkdownToHTML([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`<ul data-type="taskList">`, `<li data-type="taskItem" data-checked="true"><p>done</p></li>`,
		`data-checked="false"`, `<code data-language="python">`, `<ol data-start="3">`, `style="text-align:left"`, `<del>gone</del>`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in\n%s", want, got)
		}
	}
	if r := schema(t).Validate(got, "RICH_HTML"); !r.OK {
		t.Fatalf("markdown output rejected: %v\n%s", kinds(r), got)
	}
}

const media = "/media/content/cabcdefghijklmnopqrstuvwx"

func TestValidateImages(t *testing.T) {
	s := schema(t)
	r := s.Validate(`<img src="`+media+`" alt="A figure" width="640" height="480">`, "RICH_HTML")
	if !r.OK || len(r.Warnings) != 0 {
		t.Fatalf("a lone uploaded image must be valid: %v %v", kinds(r), r.Warnings)
	}
	r = s.Validate(`<p>x</p><img src="`+media+`">`, "RICH_HTML")
	if !r.OK || len(r.Warnings) != 1 || r.Warnings[0].Path != "img[1]" {
		t.Fatalf("missing alt must be a warning only: %v %+v", kinds(r), r.Warnings)
	}
	r = s.Validate(`<p>x</p><img src="`+media+`" alt="`+strings.Repeat("字", s.Images.AltChars+1)+`">`, "RICH_HTML")
	if r.OK || kinds(r)[0] != "attribute:alt" {
		t.Fatalf("over-long alt accepted: %v", kinds(r))
	}
	if s.Images.Upload.MaxBytes != 8<<20 || s.Images.Upload.Field != "file" || s.Images.Upload.Path != "/api/v1/media" {
		t.Fatalf("embedded upload rule: %+v", s.Images.Upload)
	}
}

func TestClassifySrc(t *testing.T) {
	s := schema(t)
	cases := map[string]SrcKind{
		media: SrcMedia, " " + media + " ": SrcMedia, media + "x": SrcLocal,
		"https://example.org/a.png": SrcExternal, "HTTP://x/a.png": SrcExternal, "data:image/png;base64,AA": SrcExternal,
		"//cdn.example/a.png": SrcExternal, "file:///tmp/a.png": SrcExternal,
		"./fig.png": SrcLocal, "fig.png": SrcLocal, "/Users/me/fig.png": SrcLocal, `C:\figs\a.png`: SrcLocal, "C:/figs/a.png": SrcLocal, "C:%5Cfigs%5Ca.png": SrcLocal, "../a b.png": SrcLocal,
	}
	for src, want := range cases {
		if got := s.ClassifySrc(src); got != want {
			t.Errorf("%q: got %d, want %d", src, got, want)
		}
	}
}

func TestRewriteImages(t *testing.T) {
	body := `<p>a</p><img src="./a.png" alt="A"><ul><li><p><img src="` + media + `"></p></li></ul>`
	images, err := Images(body)
	if err != nil || len(images) != 2 || images[0].Path != "img[1]" || images[1].Path != "ul[1]/li[1]/p[1]/img[1]" || images[1].Position != 2 {
		t.Fatalf("%+v %v", images, err)
	}
	got, err := RewriteImages(body, func(img Image) (Replacement, bool) {
		return Replacement{Src: "/media/content/cnew", Width: 10, Height: 20}, img.Src == "./a.png"
	})
	if err != nil || !strings.Contains(got, `<img src="/media/content/cnew" alt="A" width="10" height="20"/>`) || !strings.Contains(got, media) {
		t.Fatalf("%s %v", got, err)
	}
	if same, _ := RewriteImages(body, func(Image) (Replacement, bool) { return Replacement{}, false }); same != body {
		t.Fatal("unchanged body was re-serialized")
	}
}

func TestMarkdownImages(t *testing.T) {
	got, err := MarkdownToHTML([]byte("Intro\n\n![A chart](" + media + " \"title\")\n\nInline ![x](" + media + ") here.\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := "<p>Intro</p>\n<img src=\"" + media + "\" alt=\"A chart\"/>"
	if !strings.HasPrefix(got, want) || strings.Contains(got, "title") || !strings.Contains(got, `<p>Inline <img`) {
		t.Fatalf("got %s", got)
	}
	if r := schema(t).Validate(got, "RICH_HTML"); !r.OK {
		t.Fatalf("markdown image rejected: %v", kinds(r))
	}
}
