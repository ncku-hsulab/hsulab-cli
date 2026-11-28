// Package apicmd implements `hsulab api`, an authenticated escape hatch to any Portal or
// website endpoint. It guarantees that every web feature is reachable from the CLI even before
// a dedicated command exists, with the same server-side permissions.
package apicmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

type options struct {
	method  string
	site    bool
	raw     []string
	typed   []string
	query   []string
	input   string
	include bool
}

// NewCmd returns `hsulab api`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	opts := &options{}
	cmd := &cobra.Command{
		Use:   "api <path>",
		Short: "Make an authenticated request to the Portal or website API",
		Long: `Send an authenticated request and print the response body.

The path is relative to the Portal origin (or the website API origin with --site), for
example /api/v1/admin/app-routes. The Portal's OpenAPI description is at /api/openapi.json
and the website's at /api/v1/openapi.json.

Fields: -f key=value sends a string; -F key=value sends JSON (numbers, true/false, null,
arrays, objects, or @file to read JSON from a file). Fields become the JSON body for
POST/PUT/PATCH/DELETE and query parameters for GET. Nested keys use dots: -F upstream.port=8080.`,
		Example: `  hsulab api /api/v1/me
  hsulab api /api/v1/admin/app-routes --jq '.routes[].hostname'
  hsulab api -X PATCH /api/v1/admin/app-routes/ID -F enabled=false -F expectedRevision=3
  hsulab api --site /api/v1/content -q kind=blog
  hsulab api -X POST /api/v1/admin/users --input user.json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return run(cmd, f, opts, args[0])
		},
	}
	flags := cmd.Flags()
	flags.StringVarP(&opts.method, "method", "X", "", "HTTP method (default GET, or POST when fields are given)")
	flags.BoolVar(&opts.site, "site", false, "send to the website API instead of the Portal")
	flags.StringArrayVarP(&opts.raw, "raw-field", "f", nil, "add a string field key=value")
	flags.StringArrayVarP(&opts.typed, "field", "F", nil, "add a JSON field key=value")
	flags.StringArrayVarP(&opts.query, "query", "q", nil, "add a query parameter key=value")
	flags.StringVar(&opts.input, "input", "", "read the request body from a file (- for stdin)")
	flags.BoolVarP(&opts.include, "include", "i", false, "print the HTTP status and headers to stderr")
	return cmd
}

func run(cmd *cobra.Command, f *cmdutil.Factory, opts *options, path string) error {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	parsed, err := url.Parse(path)
	if err != nil || parsed.Host != "" || parsed.Scheme != "" {
		return clierr.UsageError("path must be a path on the API origin, not a full URL")
	}
	query := parsed.Query()
	for _, pair := range opts.query {
		key, value, ok := strings.Cut(pair, "=")
		if !ok {
			return clierr.UsageError("--query %q must be key=value", pair)
		}
		query.Add(key, value)
	}
	fields, err := buildFields(f, opts)
	if err != nil {
		return err
	}
	method := strings.ToUpper(opts.method)
	if method == "" {
		method = http.MethodGet
		if len(fields) > 0 || opts.input != "" {
			method = http.MethodPost
		}
	}
	req := api.Request{Method: method, Path: parsed.Path, Query: query}
	switch {
	case opts.input != "":
		if len(fields) > 0 {
			return clierr.UsageError("--input cannot be combined with fields")
		}
		value := opts.input
		if value != "-" {
			value = "@" + value
		}
		body, err := cmdutil.ReadInput(f.IOStreams, value)
		if err != nil {
			return err
		}
		req.Body = bytes.NewReader(body)
	case len(fields) > 0 && method == http.MethodGet:
		for key, value := range fields {
			query.Set(key, fmt.Sprint(value))
		}
	case len(fields) > 0:
		req.Body = fields
	}

	var client *api.Client
	if opts.site {
		client, err = f.Site()
	} else {
		client, err = f.Portal()
	}
	if err != nil {
		return err
	}
	res, err := client.Raw(cmd.Context(), req)
	if err != nil {
		return err
	}
	if opts.include {
		_, _ = fmt.Fprintf(f.IOStreams.ErrOut, "HTTP %d\n", res.Status)
		for key, values := range res.Header {
			_, _ = fmt.Fprintf(f.IOStreams.ErrOut, "%s: %s\n", key, strings.Join(values, ", "))
		}
	}
	var decoded any
	isJSON := len(res.Body) > 0 && json.Unmarshal(res.Body, &decoded) == nil
	if res.Status >= 400 {
		// Print the body for inspection, then fail with the mapped exit code.
		if len(res.Body) > 0 {
			_, _ = f.IOStreams.Out.Write(res.Body)
			_, _ = fmt.Fprintln(f.IOStreams.Out)
		}
		code := "http_" + strconv.Itoa(res.Status)
		if m, ok := decoded.(map[string]any); ok {
			if c, ok := m["error"].(string); ok {
				code = c
			}
		}
		return &clierr.Error{Exit: exitFor(res.Status), Code: code, Message: fmt.Sprintf("%s %s returned HTTP %d (%s)", method, parsed.Path, res.Status, code)}
	}
	if !isJSON {
		_, err := f.IOStreams.Out.Write(res.Body)
		return err
	}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(decoded, nil)
}

func exitFor(status int) clierr.ExitCode {
	switch status {
	case http.StatusUnauthorized:
		return clierr.ExitAuth
	case http.StatusForbidden:
		return clierr.ExitForbidden
	case http.StatusNotFound:
		return clierr.ExitNotFound
	case http.StatusConflict:
		return clierr.ExitConflict
	case http.StatusTooManyRequests:
		return clierr.ExitRateLimited
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return clierr.ExitInvalid
	}
	return clierr.ExitError
}

func buildFields(f *cmdutil.Factory, opts *options) (map[string]any, error) {
	fields := map[string]any{}
	for _, pair := range opts.raw {
		key, value, ok := strings.Cut(pair, "=")
		if !ok {
			return nil, clierr.UsageError("-f %q must be key=value", pair)
		}
		if err := setPath(fields, key, value); err != nil {
			return nil, err
		}
	}
	for _, pair := range opts.typed {
		key, value, ok := strings.Cut(pair, "=")
		if !ok {
			return nil, clierr.UsageError("-F %q must be key=value", pair)
		}
		parsed, err := parseTyped(f, value)
		if err != nil {
			return nil, clierr.UsageError("-F %s: %v", key, err)
		}
		if err := setPath(fields, key, parsed); err != nil {
			return nil, err
		}
	}
	return fields, nil
}

func parseTyped(f *cmdutil.Factory, value string) (any, error) {
	if strings.HasPrefix(value, "@") {
		data, err := cmdutil.ReadInput(f.IOStreams, value)
		if err != nil {
			return nil, err
		}
		value = string(data)
	}
	var parsed any
	if err := json.Unmarshal([]byte(value), &parsed); err != nil {
		// Unquoted words are strings, matching `gh api -F`.
		return value, nil //nolint:nilerr // a non-JSON value is deliberately a string
	}
	return parsed, nil
}

func setPath(fields map[string]any, key string, value any) error {
	parts := strings.Split(key, ".")
	current := fields
	for i, part := range parts {
		if part == "" {
			return clierr.UsageError("invalid field name %q", key)
		}
		if i == len(parts)-1 {
			current[part] = value
			return nil
		}
		next, ok := current[part].(map[string]any)
		if !ok {
			next = map[string]any{}
			current[part] = next
		}
		current = next
	}
	return nil
}
