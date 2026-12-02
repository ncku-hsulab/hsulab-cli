package api

import (
	"encoding/json"
	"fmt"
	"strings"
)

// problem is what an error body says, whatever its shape:
//   - Portal: {"error": "invalid_hostname"} and sometimes "message"
//   - website: {"error", "message", "details": {"issues": [{path, code, message}]}}
//   - request validation by @hono/zod-openapi: {"success": false, "error": {"name": "ZodError",
//     "issues": [...]}} or, with Zod 4, the issues as a JSON string in error.message
//   - RFC 9457 problem+json: {"type", "title", "detail", "errors" | "invalid-params"}
//   - OAuth: {"error", "error_description"}
type problem struct {
	Code       string
	Message    string
	Fields     []fieldError
	RetryAfter *int
	// Details is the structured part kept for --output json: "details" when the server sent it,
	// otherwise the whole body.
	Details json.RawMessage
}

type fieldError struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

// parseProblem reads an error body. Unknown or non-JSON bodies yield an empty problem.
func parseProblem(body []byte) problem {
	var p problem
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) != nil {
		return p
	}
	p.Details = json.RawMessage(body)
	if d, ok := raw["details"]; ok && len(d) > 0 && string(d) != "null" {
		p.Details = d
	}
	str := func(key string) string {
		var s string
		if v, ok := raw[key]; ok && json.Unmarshal(v, &s) == nil {
			return strings.TrimSpace(s)
		}
		return ""
	}
	if v, ok := raw["retryAfter"]; ok {
		var n int
		if json.Unmarshal(v, &n) == nil {
			p.RetryAfter = &n
		}
	}

	p.Code = str("error")
	if p.Code == "" {
		p.Code = str("code")
	}
	for _, key := range []string{"message", "detail", "error_description", "title"} {
		if p.Message = str(key); p.Message != "" {
			break
		}
	}
	// {"error": {...}}: a validation error object.
	if v, ok := raw["error"]; ok && len(v) > 0 && v[0] == '{' {
		var inner struct {
			Name    string          `json:"name"`
			Message string          `json:"message"`
			Issues  json.RawMessage `json:"issues"`
		}
		if json.Unmarshal(v, &inner) == nil {
			p.Fields = append(p.Fields, parseIssues(inner.Issues)...)
			if len(p.Fields) == 0 && strings.HasPrefix(strings.TrimSpace(inner.Message), "[") {
				p.Fields = parseIssues(json.RawMessage(inner.Message))
			}
			if inner.Name == "ZodError" || len(p.Fields) > 0 {
				p.Code = "invalid_request"
			} else if p.Message == "" {
				p.Message = strings.TrimSpace(inner.Message)
			}
		}
	}
	for _, key := range []string{"issues", "errors", "invalid-params", "fieldErrors"} {
		if v, ok := raw[key]; ok {
			p.Fields = append(p.Fields, parseIssues(v)...)
		}
	}
	if d, ok := raw["details"]; ok {
		var details map[string]json.RawMessage
		if json.Unmarshal(d, &details) == nil {
			p.Fields = append(p.Fields, parseIssues(details["issues"])...)
		}
	}
	return p
}

// parseIssues reads a list of field problems in the common shapes: Zod issues (path as an
// array or a dotted string), RFC 9457 {pointer|name, detail|reason}, {field, message}, and a
// {field: [messages]} map.
func parseIssues(data json.RawMessage) []fieldError {
	if len(data) == 0 {
		return nil
	}
	var list []map[string]json.RawMessage
	if json.Unmarshal(data, &list) != nil {
		var byField map[string][]string
		if json.Unmarshal(data, &byField) != nil {
			return nil
		}
		var out []fieldError
		for field, messages := range byField {
			if len(messages) > 0 {
				out = append(out, fieldError{Path: field, Message: messages[0]})
			}
		}
		return out
	}
	var out []fieldError
	for _, item := range list {
		f := fieldError{Path: issuePath(item)}
		for _, key := range []string{"message", "detail", "reason"} {
			var s string
			if json.Unmarshal(item[key], &s) == nil && s != "" {
				f.Message = s
				break
			}
		}
		if f.Message != "" {
			out = append(out, f)
		}
	}
	return out
}

func issuePath(item map[string]json.RawMessage) string {
	for _, key := range []string{"path", "field", "name", "pointer"} {
		v, ok := item[key]
		if !ok {
			continue
		}
		var s string
		if json.Unmarshal(v, &s) == nil {
			return strings.TrimPrefix(strings.ReplaceAll(s, "/", "."), ".")
		}
		var parts []any
		if json.Unmarshal(v, &parts) == nil {
			out := make([]string, len(parts))
			for i, part := range parts {
				out[i] = fmt.Sprint(part)
			}
			return strings.Join(out, ".")
		}
	}
	return ""
}

// summary is the server's explanation in one line: its message, else its field problems
// (at most three), else "".
func (p problem) summary() string {
	if len(p.Fields) == 0 {
		return p.Message
	}
	parts := make([]string, 0, 3)
	for i, f := range p.Fields {
		if i == 3 {
			parts = append(parts, msg.T("more_problems", len(p.Fields)-3))
			break
		}
		if f.Path != "" {
			parts = append(parts, f.Path+": "+f.Message)
		} else {
			parts = append(parts, f.Message)
		}
	}
	fields := strings.Join(parts, "; ")
	if p.Message == "" || p.Code == "invalid_request" && strings.EqualFold(p.Message, "invalid request") {
		return fields
	}
	return p.Message + " (" + fields + ")"
}
