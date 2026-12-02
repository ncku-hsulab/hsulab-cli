package site

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

func apiGet(path string) api.Request { return api.Request{Method: http.MethodGet, Path: path} }

var taxonomyActions = []string{"create-category", "update-category", "delete-category", "create-series", "update-series", "delete-series"}

func newTaxonomyCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "taxonomy",
		Short: "Post categories, series and the IDs used in content files",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "options",
		Short: "List categories, series, tags, members and publications usable in posts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := f.Site()
			if err != nil {
				return err
			}
			var result any
			if err := client.Do(cmd.Context(), apiGet("/api/v1/post-options"), &result); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(result, nil)
		},
	})
	var fields []string
	change := &cobra.Command{
		Use:   "change <action> -F key=value…",
		Short: "Create, update or delete a category or series (editors)",
		Long: "Actions: " + strings.Join(taxonomyActions, ", ") + `.
Fields are the website API's (see TaxonomyChange in its OpenAPI): e.g. slug, nameZh, nameEn, id, version, expectedPosts.
Deletions need expectedPosts, the number of posts you saw in the category or series.`,
		Example: `  hsulab site taxonomy change create-category -F slug=infrastructure -F nameZh=基礎設施 -F nameEn=Infrastructure
  hsulab site taxonomy change delete-series -F id=… -F version=2 -F expectedPosts=0`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !contains(taxonomyActions, args[0]) {
				return clierr.UsageError("%s", msg.T("bad_action", strings.Join(taxonomyActions, ", ")))
			}
			body := map[string]any{"action": args[0]}
			for _, pair := range fields {
				key, value, ok := strings.Cut(pair, "=")
				if !ok {
					return clierr.UsageError("%s", msg.T("field_key_value", pair))
				}
				var parsed any
				if json.Unmarshal([]byte(value), &parsed) != nil {
					parsed = value
				}
				body[key] = parsed
			}
			result, err := call(cmd.Context(), f, http.MethodPost, "/api/v1/taxonomy", nil, body)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(result, nil)
		},
	}
	change.Flags().StringArrayVarP(&fields, "field", "F", nil, "field key=value (JSON values allowed)")
	cmd.AddCommand(change)
	return cmd
}
