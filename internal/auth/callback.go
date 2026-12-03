package auth

import (
	_ "embed"
	"html/template"
	"io"

	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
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
	// callbackContinue is a sign-in whose next step is in the Portal (detail is its URL): the page goes there.
	callbackContinue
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
	// Lang is the page's language tag.
	Lang string
	// Continue is the Portal page this tab goes on to, with a button for when the redirect does not run.
	Continue      string
	ContinueLabel string
}

// renderCallback writes the page for one callback result. command is the CLI command that
// started the sign-in (`hsulab auth login` or `hsulab auth verify`).
func renderCallback(w io.Writer, kind callbackKind, command, detail string) error {
	var view callbackView
	switch kind {
	case callbackSignedIn:
		view = callbackView{Title: msg.T("page_signed_in"), Message: msg.T("page_signed_in_note"), Glyph: "M7.5 12.4l3 3 6-6.3", Done: true}
	case callbackContinue:
		view = callbackView{Title: msg.T("page_signed_in"), Message: msg.T("page_continue_note"), Glyph: "M7.5 12.4l3 3 6-6.3", Done: true, Continue: detail, ContinueLabel: msg.T("page_continue")}
	case callbackDenied:
		view = callbackView{Title: msg.T("page_denied"), Message: msg.T("page_denied_note"), Glyph: "M9 9l6 6M15 9l-6 6"}
	default:
		view = callbackView{Title: msg.T("page_failed"), Message: msg.T("page_failed_note"), Command: command, Detail: detail, Glyph: "M8.5 12h7"}
	}
	view.Lang = i18n.Current().String()
	return callbackTemplate.Execute(w, view)
}
