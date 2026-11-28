// Package site implements `hsulab site`: website posts, news, pages and publications through
// the website's versioned API, plus the rich-text schema and validator agents write against.
package site

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
	"github.com/ncku-hsulab/hsulab-cli/internal/richtext"
)

// NewCmd returns `hsulab site`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "site",
		Short: "Write and manage website content",
		Long: `Write and manage website content: blog posts, news, custom pages and publications.

Content files are Markdown (or HTML) with YAML front matter that uses the website API's
field names. Run ` + "`hsulab site schema`" + ` for the allowed HTML and ` + "`hsulab site validate`" + ` to
check a file before uploading. Permissions are the website's: members write their own blog
posts, editors and administrators manage everything.`,
	}
	cmd.AddCommand(newContentCmd(f), newPublicationCmd(f), newTaxonomyCmd(f),
		newSchemaCmd(f), newValidateCmd(f), newRenderCmd(f))
	return cmd
}

// call is a small helper around the website client for JSON calls decoded into generic
// values; the server's schema defines the shapes.
func call(ctx context.Context, f *cmdutil.Factory, method, path string, query url.Values, body any) (map[string]any, error) {
	client, err := f.Site()
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	return out, client.Do(ctx, api.Request{Method: method, Path: path, Query: query, Body: body}, &out)
}

func newSchemaCmd(f *cmdutil.Factory) *cobra.Command {
	var remote bool
	cmd := &cobra.Command{
		Use:   "schema",
		Short: "Print the rich-text schema: allowed HTML elements, attributes, styles and links",
		Long: `Print the machine-readable rules for stored rich text (JSON). Bodies must use only these
elements and attributes; links must follow the link rules. --remote fetches the schema
from the website instead of the copy built into this CLI.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			data := richtext.EmbeddedJSON()
			if remote {
				client, err := f.Site()
				if err != nil {
					return err
				}
				res, err := client.Raw(cmd.Context(), api.Request{Method: http.MethodGet, Path: "/api/v1/rich-text/schema"})
				if err != nil {
					return err
				}
				if res.Status != http.StatusOK {
					return fmt.Errorf("GET /api/v1/rich-text/schema: HTTP %d", res.Status)
				}
				data = res.Body
			}
			var decoded any
			if err := json.Unmarshal(data, &decoded); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(decoded, nil)
		},
	}
	cmd.Flags().BoolVar(&remote, "remote", false, "fetch the schema from the website")
	return cmd
}

func newValidateCmd(f *cmdutil.Factory) *cobra.Command {
	var remote bool
	var format string
	cmd := &cobra.Command{
		Use:   "validate <file|->",
		Short: "Check a content file against the rich-text rules",
		Long: `Check a content file (Markdown or HTML, with optional front matter) and report every
element, attribute, style or link the website would refuse. Exits 6 when there are problems.
--remote also asks the website's own sanitiser, which is the final authority.`,
		Example: `  hsulab site validate post.md
  hsulab site validate --format html --remote body.html`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, err := readDocument(f, args[0])
			if err != nil {
				return err
			}
			if format != "" {
				doc.Format = format
			}
			body, bodyFormat, err := doc.StoredBody()
			if err != nil {
				return err
			}
			schema, err := richtext.Embedded()
			if err != nil {
				return err
			}
			report := schema.Validate(body, bodyFormat)
			result := map[string]any{"local": report}
			ok := report.OK
			if remote {
				server, err := call(cmd.Context(), f, http.MethodPost, "/api/v1/rich-text/validate", nil,
					map[string]any{"body": body, "bodyFormat": bodyFormat})
				if err != nil {
					return err
				}
				result["remote"] = server
				if serverOK, _ := server["ok"].(bool); !serverOK {
					ok = false
				}
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			if err := printer.Print(result, func(t *output.Table) {
				if report.OK {
					t.Field("Local check", fmt.Sprintf("ok (%d characters, schema %s)", report.TextChars, report.SchemaVersion))
				}
				for _, p := range report.Problems {
					location := p.Path
					if location == "" {
						location = "-"
					}
					t.Field(p.Kind, fmt.Sprintf("%s at %s: %s", p.Name, location, p.Message))
				}
				if remote {
					t.Field("Website check", fmt.Sprint(result["remote"]))
				}
			}); err != nil {
				return err
			}
			if !ok {
				return &clierr.Error{Exit: clierr.ExitInvalid, Code: "content_rejected", Message: "the content does not meet the website's rich-text rules"}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&remote, "remote", false, "also validate with the website (requires sign-in)")
	cmd.Flags().StringVar(&format, "format", "", "body format: markdown, html or plain (default: from front matter or extension)")
	return cmd
}

func newRenderCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "render <file.md|->",
		Short: "Convert a Markdown content file to the stored HTML and print it",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			doc, err := readDocument(f, args[0])
			if err != nil {
				return err
			}
			body, _, err := doc.StoredBody()
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(f.IOStreams.Out, body)
			return err
		},
	}
}

func readDocument(f *cmdutil.Factory, path string) (*Document, error) {
	source := path
	if path != "-" {
		source = "@" + path
	}
	data, err := cmdutil.ReadInput(f.IOStreams, source)
	if err != nil {
		return nil, err
	}
	return ParseDocument(data, path)
}

func writeFile(path string, data []byte) error {
	if path == "-" {
		return nil
	}
	return os.WriteFile(path, data, 0o644) //nolint:gosec // content files are not secret
}
