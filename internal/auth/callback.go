package auth

import (
	_ "embed"
	"html/template"
	"io"
)

// callbackPage is the page the browser shows at the CLI's loopback callback: calm, branded,
// one status and one line of guidance. It is self-contained (inline CSS and SVG, no scripts,
// no requests) and every value is escaped by html/template.
//
//go:embed callback.html
var callbackSource string

var callbackTemplate = template.Must(template.New("callback").Parse(callbackSource))

// callbackCSP allows nothing but the page's own inline styles.
const callbackCSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

type callbackKind int

const (
	callbackSignedIn callbackKind = iota
	callbackDenied
	callbackFailed
)

type callbackView struct {
	Title   string
	Message string
	// Command is the command to run again, shown as code after Message.
	Command string
	// Detail is the reason a sign-in failed, as plain text.
	Detail string
	Glyph  string
	Done   bool
}

// renderCallback writes the page for one callback result. command is the CLI command that
// started the sign-in (`hsulab auth login` or `hsulab auth verify`).
func renderCallback(w io.Writer, kind callbackKind, command, detail string) error {
	var view callbackView
	switch kind {
	case callbackSignedIn:
		view = callbackView{Title: "已登入 HsuLab CLI", Message: "可以關閉這個分頁，回到終端機。", Glyph: "M7.5 12.4l3 3 6-6.3", Done: true}
	case callbackDenied:
		view = callbackView{Title: "已取消登入", Message: "這次登入在 Portal 被拒絕了。可以關閉這個分頁。", Glyph: "M9 9l6 6M15 9l-6 6"}
	default:
		view = callbackView{Title: "登入未完成", Message: "請在終端機重新執行 ", Command: command, Detail: detail, Glyph: "M8.5 12h7"}
	}
	return callbackTemplate.Execute(w, view)
}
