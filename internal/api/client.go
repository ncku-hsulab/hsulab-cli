// Package api is the HTTP transport shared by every command: bearer authentication with one
// transparent retry after a refresh, JSON encoding, and mapping server error bodies onto the
// CLI's stable error codes. Feature packages build typed calls on top of it.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/build"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// TokenSource yields bearer tokens. rejected is a token the server just refused.
type TokenSource func(ctx context.Context, rejected string) (string, error)

// Client calls one API (the Portal or the website).
type Client struct {
	BaseURL string
	HTTP    *http.Client
	Token   TokenSource
	// Service names the API in error messages ("Portal", "website").
	Service string
}

// Request describes one call.
type Request struct {
	Method string
	Path   string // absolute path, e.g. /api/v1/admin/app-routes
	Query  url.Values
	Body   any // JSON-encoded unless it is an io.Reader
	// ContentType overrides application/json for io.Reader bodies.
	ContentType string
	// Header adds request headers, such as If-Match.
	Header http.Header
}

// Response is a raw API answer, used by `hsulab api`.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Do sends req and decodes a JSON success body into out (when out is non-nil).
func (c *Client) Do(ctx context.Context, req Request, out any) error {
	res, err := c.Raw(ctx, req)
	if err != nil {
		return err
	}
	if res.Status >= 400 {
		return c.decodeError(req, res)
	}
	if out == nil || len(res.Body) == 0 {
		return nil
	}
	if err := json.Unmarshal(res.Body, out); err != nil {
		return fmt.Errorf("decode %s response from %s %s: %w", c.Service, req.Method, req.Path, err)
	}
	return nil
}

// Raw sends req and returns the response without interpreting the status.
func (c *Client) Raw(ctx context.Context, req Request) (*Response, error) {
	var body []byte
	contentType := req.ContentType
	switch v := req.Body.(type) {
	case nil:
	case io.Reader:
		data, err := io.ReadAll(v)
		if err != nil {
			return nil, err
		}
		body = data
		if contentType == "" {
			contentType = "application/json"
		}
	default:
		data, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}
		body, contentType = data, "application/json"
	}
	token, err := c.Token(ctx, "")
	if err != nil {
		return nil, err
	}
	res, err := c.send(ctx, req, body, contentType, token)
	if err != nil {
		return nil, err
	}
	if res.Status == http.StatusUnauthorized {
		// The cached token may have been revoked or expired early; refresh once.
		if token, err = c.Token(ctx, token); err != nil {
			return nil, err
		}
		if res, err = c.send(ctx, req, body, contentType, token); err != nil {
			return nil, err
		}
	}
	return res, nil
}

func (c *Client) send(ctx context.Context, req Request, body []byte, contentType, token string) (*Response, error) {
	target := strings.TrimRight(c.BaseURL, "/") + req.Path
	if len(req.Query) > 0 {
		target += "?" + req.Query.Encode()
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, req.Method, target, reader)
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", "hsulab-cli/"+build.Version)
	if contentType != "" {
		httpReq.Header.Set("Content-Type", contentType)
	}
	for key, values := range req.Header {
		for _, v := range values {
			httpReq.Header.Add(key, v)
		}
	}
	res, err := c.HTTP.Do(httpReq)
	if err != nil {
		return nil, &clierr.Error{
			Exit: clierr.ExitError, Code: "network_error",
			Message: msg.T("unreachable", serviceName(c.Service), err), Err: err,
		}
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	return &Response{Status: res.StatusCode, Header: res.Header, Body: data}, nil
}

// decodeError turns an error answer into a clierr.Error: the server's code, one human sentence
// (its message, its field problems, or a description of the code) and a hint when the fix is
// known. The structured body is kept in Details for --output json; terminals do not print it.
func (c *Client) decodeError(_ Request, res *Response) error {
	p := parseProblem(res.Body)
	code := p.Code
	if code == "" {
		code = "http_" + strconv.Itoa(res.Status)
	}
	e := &clierr.Error{Code: code, Message: p.summary()}
	if len(p.Details) > 0 {
		e.Details = p.Details
	}
	switch res.StatusCode() {
	case http.StatusUnauthorized:
		e.Exit, e.Hint = clierr.ExitAuth, msg.T("hint_login")
	case http.StatusForbidden:
		e.Exit = clierr.ExitForbidden
		switch code {
		case "recent_login_required":
			e.Hint = msg.T("hint_recent_login")
		case "api_token_not_allowed":
			// An API 權杖 (HSULAB_TOKEN) reached an endpoint that only a signed-in session may use.
			e.Exit, e.Message, e.Hint = clierr.ExitAuth, msg.T("api_token_not_allowed"), msg.T("hint_api_token_not_allowed")
		case "insufficient_scope":
			var body struct {
				Scope string `json:"scope"`
			}
			_ = json.Unmarshal(res.Body, &body)
			e.Message, e.Hint = msg.T("insufficient_scope", body.Scope), msg.T("hint_insufficient_scope", body.Scope)
		case "automation_account":
			e.Message = msg.T("automation_no_api_tokens")
		}
	case http.StatusNotFound:
		e.Exit = clierr.ExitNotFound
	case http.StatusConflict, http.StatusPreconditionFailed:
		e.Exit = clierr.ExitConflict
		switch code {
		case "hostname_exists", "duplicate_slug":
		case "admin_roster_required":
			// Administrator rights come from the signed roster; the CLI cannot write it, so it says where to change them.
			e.Message = msg.T("admin_roster_required")
			e.Hint = msg.T("hint_admin_roster", strings.TrimRight(c.BaseURL, "/")+"/admin/administrators")
		default:
			e.Hint = msg.T("hint_conflict")
		}
	case http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType:
		e.Exit = clierr.ExitInvalid
	case http.StatusTooManyRequests:
		e.Exit = clierr.ExitRateLimited
		if retry := res.Header.Get("Retry-After"); retry != "" {
			e.Hint = msg.T("hint_retry_after", retry)
			if seconds, err := strconv.Atoi(strings.TrimSpace(retry)); err == nil && seconds >= 0 {
				e.Err = &retryAfter{wait: time.Duration(seconds) * time.Second}
			}
		} else if p.RetryAfter != nil {
			e.Hint = msg.T("hint_retry_after_n", *p.RetryAfter)
		}
	default:
		e.Exit = clierr.ExitError
	}
	if e.Message == "" {
		e.Message = describeCode(code)
	}
	if e.Message == "" {
		e.Message = msg.T("refused", serviceName(c.Service), code)
	}
	return e
}

// retryAfter carries a 429 answer's Retry-After (in seconds) inside its clierr.Error.
type retryAfter struct{ wait time.Duration }

func (r *retryAfter) Error() string { return "retry after " + r.wait.String() }

// RetryAfter is how long a rate-limited answer asked to wait, when it said so in seconds.
func RetryAfter(err error) (time.Duration, bool) {
	var r *retryAfter
	if errors.As(err, &r) {
		return r.wait, true
	}
	return 0, false
}

// StatusCode returns the HTTP status.
func (r *Response) StatusCode() int { return r.Status }

// IsCode reports whether err is an API error with the given code.
func IsCode(err error, code string) bool {
	var e *clierr.Error
	return errors.As(err, &e) && e.Code == code
}
