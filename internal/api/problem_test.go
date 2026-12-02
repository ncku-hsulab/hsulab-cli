package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

func TestErrorBodiesBecomeOneHumanLine(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		body     string
		lang     i18n.Lang
		code     string
		message  string // exact
		contains string // or a part
	}{
		{
			name: "Portal code without a message", status: 400, body: `{"error":"invalid_hostname"}`,
			code: "invalid_hostname", message: "That hostname isn't valid.",
		},
		{
			name: "Portal code, Chinese", status: 400, body: `{"error":"invalid_hostname"}`, lang: i18n.Chinese,
			code: "invalid_hostname", message: "這個主機名稱不正確。",
		},
		{
			name: "server message wins", status: 409, body: `{"error":"hostname_exists","message":"notebook is taken"}`,
			code: "hostname_exists", message: "notebook is taken",
		},
		{
			name: "website issues", status: 400,
			body: `{"error":"invalid_request","details":{"issues":[{"path":"slug","code":"too_small","message":"Too short"},{"path":"title.en","code":"x","message":"Required"}]}}`,
			code: "invalid_request", message: "slug: Too short; title.en: Required",
		},
		{
			name: "Zod 3 error object", status: 400,
			body: `{"success":false,"error":{"name":"ZodError","issues":[{"code":"too_big","path":["hostnameLabel"],"message":"String must contain at most 63 character(s)"}]}}`,
			code: "invalid_request", message: "hostnameLabel: String must contain at most 63 character(s)",
		},
		{
			name: "Zod 4 issues as a JSON string", status: 400,
			body: `{"success":false,"error":{"name":"ZodError","message":"[{\"code\":\"invalid_type\",\"path\":[\"upstream\",\"port\"],\"message\":\"Expected number\"}]"}}`,
			code: "invalid_request", message: "upstream.port: Expected number",
		},
		{
			name: "problem+json detail", status: 422,
			body:    `{"type":"about:blank","title":"Unprocessable","detail":"hostname must end in apps.hsulab.net","errors":[{"pointer":"/hostnameLabel","detail":"bad label"}]}`,
			message: "hostname must end in apps.hsulab.net (hostnameLabel: bad label)",
		},
		{name: "problem+json title only", status: 403, body: `{"title":"Forbidden"}`, message: "Forbidden"},
		{
			name: "OAuth description", status: 400, body: `{"error":"invalid_grant","error_description":"refresh token expired"}`,
			code: "invalid_grant", message: "refresh token expired",
		},
		{
			name: "many issues are cut", status: 400,
			body:    `{"error":"invalid_request","issues":[{"path":"a","message":"1"},{"path":"b","message":"2"},{"path":"c","message":"3"},{"path":"d","message":"4"},{"path":"e","message":"5"}]}`,
			message: "a: 1; b: 2; c: 3; 2 more",
		},
		{
			name: "unknown code", status: 400, body: `{"error":"weird_thing"}`,
			code: "weird_thing", message: "The request was refused by the Portal (weird_thing).",
		},
		{
			name: "HTML from a proxy", status: 502, body: `<html><body>Bad Gateway</body></html>`,
			code: "http_502", contains: "http_502",
		},
		{name: "empty body", status: 404, body: ``, code: "http_404", contains: "http_404"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			defer i18n.Set(c.lang)()
			client := &Client{Service: "Portal"}
			err := client.decodeError(Request{Method: http.MethodPost, Path: "/x"}, &Response{Status: c.status, Header: http.Header{}, Body: []byte(c.body)})
			e := clierr.AsError(err)
			if c.code != "" && e.Code != c.code {
				t.Errorf("code %q, want %q", e.Code, c.code)
			}
			if c.message != "" && e.Message != c.message {
				t.Errorf("message %q, want %q", e.Message, c.message)
			}
			if c.contains != "" && !strings.Contains(e.Message, c.contains) {
				t.Errorf("message %q does not contain %q", e.Message, c.contains)
			}
			if strings.ContainsAny(e.Message, "{}") || strings.Contains(e.Message, "/x") {
				t.Errorf("message shows raw JSON or the request path: %q", e.Message)
			}
			if strings.Contains(e.Message, "\n") {
				t.Errorf("message spans lines: %q", e.Message)
			}
		})
	}
}
