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
		`<p>x<script>alert(1)</script></p>`:          "element:script",
		`<p onclick="x()">x</p>`:                     "attribute:onclick",
		`<p class="lead">x</p>`:                      "attribute:class",
		`<img src="/a.png">`:                         "element:img",
		`<p><a href="javascript:alert(1)">x</a></p>`: "link:javascript:alert(1)",
		`<p><a href="//evil.example">x</a></p>`:      "link://evil.example",
		`<p style="position: fixed">x</p>`:           "style:position",
		`<p style="color: url(x)">x</p>`:             "style:color",
		`<h5>x</h5>`:                                 "element:h5",
		`<p>x<!-- note --></p>`:                      "element:#comment",
		`<p><input type="text"></p><p>x</p>`:         "attribute:type",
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

func TestMarkdownImageIsReported(t *testing.T) {
	got, err := MarkdownToHTML([]byte("![x](/a.png)\n"))
	if err != nil {
		t.Fatal(err)
	}
	if r := schema(t).Validate(got, "RICH_HTML"); r.OK {
		t.Fatal("image accepted")
	}
}
