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
	res, err := c.HTTP.Do(httpReq)
	if err != nil {
		return nil, &clierr.Error{
			Exit: clierr.ExitError, Code: "network_error",
			Message: fmt.Sprintf("cannot reach the %s: %v", c.Service, err), Err: err,
		}
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	return &Response{Status: res.StatusCode, Header: res.Header, Body: data}, nil
}

// errorBody covers the Portal's {error, message?} and the website's {error, message, details}.
type errorBody struct {
	Error      string          `json:"error"`
	Message    string          `json:"message"`
	Details    json.RawMessage `json:"details"`
	RetryAfter *int            `json:"retryAfter"`
}

func (c *Client) decodeError(req Request, res *Response) error {
	body := errorBody{}
	_ = json.Unmarshal(res.Body, &body)
	code := body.Error
	if code == "" {
		code = "http_" + strconv.Itoa(res.Status)
	}
	e := &clierr.Error{Code: code, Message: body.Message}
	if len(body.Details) > 0 {
		e.Details = body.Details
	} else if len(res.Body) > 0 && json.Valid(res.Body) {
		e.Details = json.RawMessage(res.Body)
	}
	switch res.StatusCode() {
	case http.StatusUnauthorized:
		e.Exit, e.Hint = clierr.ExitAuth, "run `hsulab auth login`"
	case http.StatusForbidden:
		e.Exit = clierr.ExitForbidden
		if code == "recent_login_required" {
			e.Hint = "this action needs an identity check from the last five minutes: run `hsulab auth verify` (a person approves in the browser), then retry"
		}
	case http.StatusNotFound:
		e.Exit = clierr.ExitNotFound
	case http.StatusConflict, http.StatusPreconditionFailed:
		e.Exit, e.Hint = clierr.ExitConflict, "re-read the object and retry with its current version"
	case http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType:
		e.Exit = clierr.ExitInvalid
	case http.StatusTooManyRequests:
		e.Exit = clierr.ExitRateLimited
		if retry := res.Header.Get("Retry-After"); retry != "" {
			e.Hint = "retry after " + retry + "s"
		} else if body.RetryAfter != nil {
			e.Hint = fmt.Sprintf("retry after %ds", *body.RetryAfter)
		}
	default:
		e.Exit = clierr.ExitError
	}
	if e.Message == "" {
		e.Message = fmt.Sprintf("%s %s %s: %s", c.Service, req.Method, req.Path, code)
	}
	return e
}

// StatusCode returns the HTTP status.
func (r *Response) StatusCode() int { return r.Status }

// IsCode reports whether err is an API error with the given code.
func IsCode(err error, code string) bool {
	var e *clierr.Error
	return errors.As(err, &e) && e.Code == code
}
