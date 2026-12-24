package site

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
	"github.com/ncku-hsulab/hsulab-cli/internal/richtext"
)

var contentKinds = []string{"blog", "news", "page"}

func contentPath(kind, id string) string {
	return "/api/v1/content/" + url.PathEscape(kind) + "/" + url.PathEscape(id)
}

func checkKind(kind string) error {
	if !contains(contentKinds, kind) {
		return clierr.UsageError("%s", msg.T("bad_kind", kind))
	}
	return nil
}

func newContentCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "content",
		Aliases: []string{"post", "posts"},
		Short:   "Blog posts, news and custom pages",
		Long: `Create and manage blog posts, news and custom pages.

A content file looks like this (front matter keys are the API's field names):

  ---
  kind: blog               # blog, news or page
  slug: gpu-cluster-upgrade
  title: Upgrading the GPU cluster
  locale: zh               # zh or en
  summary: Eight nodes and a new scheduler.
  tags: [infrastructure]
  authors:
    - memberId: 2f0c…     # or: externalName: Jane Doe
  ---
  The cluster now has **eight** nodes…

Pages use visibility, navigationLabel, menuPlacement and menuPosition instead of the
post fields. ` + "`hsulab site content get --export`" + ` writes an existing item in this format.

Images are local files referenced from the body, as ![描述](./figure.png) or
<img src="./figure.png" alt="…">: create and update upload them (each file once) and rewrite
the src to the uploaded /media/content/<id>. External and data: URLs are refused before
anything is uploaded. Publishing needs alt text on every image.

Editing a published item does not change what visitors read: update saves the changes as
unpublished changes (a draft revision), and list and get show them. publish-update makes them
public; discard drops them and keeps the published version.`,
	}
	cmd.AddCommand(newContentListCmd(f), newContentGetCmd(f), newContentCreateCmd(f), newContentUpdateCmd(f),
		newContentActionCmd(f, "publish", "Publish a draft", "Published"),
		newContentActionCmd(f, "publish-update", "Make a published item's unpublished changes public", "Published changes of"),
		newContentActionCmd(f, "discard", "Drop a published item's unpublished changes", "Discarded changes of"),
		newContentActionCmd(f, "unpublish", "Return a published item to draft", "Unpublished"),
		newContentActionCmd(f, "translate", "Create the other-language draft of a post", "Translated"),
		newContentDeleteCmd(f), newContentPreviewCmd(f))
	return cmd
}

func newContentListCmd(f *cmdutil.Factory) *cobra.Command {
	var kind, status, query string
	var mine, all bool
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List content you can manage",
		Example: `  hsulab site content list --mine
  hsulab site content list --kind blog --query gpu --all`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			params := url.Values{"kind": {kind}, "status": {status}}
			if query != "" {
				params.Set("query", query)
			}
			if mine {
				params.Set("mine", "true")
			}
			items, err := paginate(cmd.Context(), f, "/api/v1/content", params, all)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(items, func(t *output.Table) {
				t.Header("KIND", "STATUS", "SLUG", "TITLE", "VERSION", "ID")
				for _, item := range items {
					t.Row(str(item, "kind"), statusText(item), str(item, "slug"), str(item, "title"), str(item, "version"), str(item, "id"))
				}
			})
		},
	}
	cmd.Flags().StringVar(&kind, "kind", "all", "all, blog, news or page")
	cmd.Flags().StringVar(&status, "status", "all", "all, DRAFT or PUBLISHED")
	cmd.Flags().StringVar(&query, "query", "", "search titles and slugs")
	cmd.Flags().BoolVar(&mine, "mine", false, "only content you author")
	cmd.Flags().BoolVar(&all, "all", false, "every item; without it only the first page")
	return cmd
}

// paginate follows nextCursor when all is set.
func paginate(ctx context.Context, f *cmdutil.Factory, path string, params url.Values, all bool) ([]map[string]any, error) {
	items := []map[string]any{}
	for {
		page, err := call(ctx, f, http.MethodGet, path, params, nil)
		if err != nil {
			return nil, err
		}
		if list, ok := page["items"].([]any); ok {
			for _, entry := range list {
				if item, ok := entry.(map[string]any); ok {
					items = append(items, item)
				}
			}
		}
		next, _ := page["nextCursor"].(string)
		if next == "" {
			return items, nil
		}
		if !all {
			cmdutil.MorePages(f.IOStreams)
			return items, nil
		}
		params.Set("cursor", next)
	}
}

// statusText is the item's status, with a mark when a published item has unpublished changes (list items carry
// revision as a flag, get carries it as an object).
func statusText(item map[string]any) string {
	if hasRevision(item) {
		return str(item, "status") + msg.T("status_with_changes")
	}
	return str(item, "status")
}

func hasRevision(item map[string]any) bool {
	switch v := item["revision"].(type) {
	case bool:
		return v
	case map[string]any:
		return true
	}
	return false
}

// revisionFields adds the unpublished changes of a published item, and the command that publishes them.
func revisionFields(t *output.Table, item map[string]any) {
	rev, ok := item["revision"].(map[string]any)
	if !ok {
		return
	}
	t.Field(msg.T("label_changes"), msg.T("changes_by", str(rev, "editor"), str(rev, "updatedAt")))
	if pub, ok := item["published"].(map[string]any); ok && str(pub, "title") != str(item, "title") {
		t.Field(msg.T("label_live_title"), str(pub, "title"))
	}
	t.Field(msg.T("label_next"), msg.T("changes_next", str(item, "kind"), str(item, "id")))
}

func str(item map[string]any, key string) string {
	switch v := item[key].(type) {
	case nil:
		return ""
	case string:
		return v
	case float64:
		return fmt.Sprintf("%.0f", v)
	default:
		return fmt.Sprint(v)
	}
}

func getContent(ctx context.Context, f *cmdutil.Factory, kind, id string) (map[string]any, error) {
	if err := checkKind(kind); err != nil {
		return nil, err
	}
	return call(ctx, f, http.MethodGet, contentPath(kind, id), nil, nil)
}

func newContentGetCmd(f *cmdutil.Factory) *cobra.Command {
	var export string
	cmd := &cobra.Command{
		Use:   "get <kind> <id>",
		Short: "Show one item, or export it as an editable content file",
		Example: `  hsulab site content get blog 6c1e… --jq .body
  hsulab site content get page 9a0d… --export about.html`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			item, err := getContent(cmd.Context(), f, args[0], args[1])
			if err != nil {
				return err
			}
			if export != "" {
				return exportItem(f, item, export)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(item, func(t *output.Table) {
				for _, key := range []string{"kind", "title", "slug", "status", "locale", "version", "id"} {
					if v := str(item, key); v != "" {
						t.Field(key, v)
					}
				}
				revisionFields(t, item)
			})
		},
	}
	cmd.Flags().StringVar(&export, "export", "", "write the item as a content file (front matter + HTML body); - for stdout")
	return cmd
}

func exportItem(f *cmdutil.Factory, item map[string]any, path string) error {
	format := "html"
	if str(item, "bodyFormat") == "PLAIN" {
		format = "plain"
	}
	fields := keepWritable(item, contentUpdateFields)
	for _, key := range []string{"version", "body", "bodyFormat"} {
		delete(fields, key)
	}
	for _, key := range []string{"id", "kind", "version", "status"} {
		fields[key] = item[key]
	}
	data, err := RenderDocument(fields, str(item, "body"), format)
	if err != nil {
		return err
	}
	if path == "-" {
		_, err := f.IOStreams.Out.Write(data)
		return err
	}
	if err := writeFile(path, data); err != nil {
		return err
	}
	cmdutil.Status(f.IOStreams, "%s", msg.T("wrote", path))
	return nil
}

// prepareBody converts and locally validates a document's body, then uploads the local
// images it references and points them at the uploads. Nothing is uploaded unless the whole
// body passes the local check.
func prepareBody(ctx context.Context, f *cmdutil.Factory, doc *Document, up *uploader) (string, string, error) {
	body, format, err := doc.StoredBody()
	if err != nil {
		return "", "", err
	}
	if format != "RICH_HTML" {
		if report := up.schema.Validate(body, format); !report.OK {
			return "", "", rejectedError(report.Problems, "")
		}
		return body, format, nil
	}
	body, err = prepareRichHTML(ctx, f, up, body, doc.Dir, "")
	return body, format, err
}

// prepareRichHTML checks an HTML body (field names a front-matter body such as bodyEn) and
// uploads its local images.
func prepareRichHTML(ctx context.Context, f *cmdutil.Factory, up *uploader, body, dir, field string) (string, error) {
	refs, problems, err := planImages(up.schema, body, dir)
	if err != nil {
		return "", err
	}
	checked, err := withPlaceholders(body, refs)
	if err != nil {
		return "", err
	}
	problems = append(problems, up.schema.Validate(checked, "RICH_HTML").Problems...)
	if len(problems) > 0 {
		return "", rejectedError(problems, field)
	}
	for i := range refs {
		refs[i].Field = field
	}
	warnMissingAlt(f, refs)
	return uploadImages(ctx, up, body, refs)
}

// rejectedError reports local validation problems, listing the first few in the message.
func rejectedError(problems []richtext.Problem, field string) error {
	where := "the body"
	if field != "" {
		where = field
	}
	lines := make([]string, 0, 6)
	for i, p := range problems {
		if i == 5 {
			lines = append(lines, fmt.Sprintf("  … and %d more", len(problems)-5))
			break
		}
		location := ""
		if p.Path != "" {
			location = msg.T("at_path", p.Path)
		}
		lines = append(lines, fmt.Sprintf("  %s %s%s: %s", p.Kind, p.Name, location, p.Message))
	}
	return &clierr.Error{
		Exit: clierr.ExitInvalid, Code: "content_rejected",
		Message: msg.T("content_problems", where, len(problems), strings.Join(lines, "\n")),
		Hint:    msg.T("hint_validate"), Details: problems,
	}
}

// newBodyUploader is the uploader a write command uses for its document's images.
func newBodyUploader(f *cmdutil.Factory) (*uploader, error) {
	schema, err := richtext.Embedded()
	if err != nil {
		return nil, err
	}
	return newUploader(f, schema), nil
}

func newContentCreateCmd(f *cmdutil.Factory) *cobra.Command {
	var file, kind string
	var publish bool
	cmd := &cobra.Command{
		Use:   "create --file <post.md>",
		Short: "Create a draft from a content file",
		Example: `  hsulab site content create --file gpu-cluster.md
  hsulab site content create --file gpu-cluster.md --publish   # public at once`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			doc, err := readDocument(f, file)
			if err != nil {
				return err
			}
			if kind == "" {
				kind = doc.String("kind")
			}
			if err := checkKind(kind); err != nil {
				return err
			}
			up, err := newBodyUploader(f)
			if err != nil {
				return err
			}
			payload := doc.APIFields()
			if unknown := unknownKeys(payload, contentCreateFields); len(unknown) > 0 {
				return clierr.UsageError("%s", msg.T("unknown_keys_for", kind, strings.Join(unknown, ", ")))
			}
			body, format, err := prepareBody(cmd.Context(), f, doc, up)
			if err != nil {
				return err
			}
			payload["kind"], payload["body"], payload["bodyFormat"] = kind, body, format
			change, err := call(cmd.Context(), f, http.MethodPost, "/api/v1/content", nil, payload)
			if err != nil {
				return err
			}
			if publish {
				id := str(change, "id")
				if change, err = contentAction(cmd.Context(), f, kind, id, "publish", change["version"]); err != nil {
					return explainAltRequired(err, up, "the draft was created (id "+id+")")
				}
			}
			return printContent(cmd.Context(), f, "Created", kind, str(change, "id"))
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "content file (Markdown/HTML with front matter), - for stdin (required)")
	cmd.Flags().StringVar(&kind, "kind", "", "blog, news or page (default: front matter `kind`)")
	cmd.Flags().BoolVar(&publish, "publish", false, "publish immediately after creating")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func newContentUpdateCmd(f *cmdutil.Factory) *cobra.Command {
	var file string
	var publish bool
	cmd := &cobra.Command{
		Use:   "update [<kind> <id>] --file <post.md>",
		Short: "Replace an item's draft with a content file",
		Long: `Update an item from a content file. Fields absent from the front matter keep their
current values. The update carries the version you edited; if someone changed the item
since, the website refuses it (exit 5) instead of overwriting their work. kind and id come
from the arguments or from the file's front matter (as written by get --export).

On a published item the update is saved as unpublished changes: visitors keep reading the
published version until publish-update (or update --publish) makes the changes public.`,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 0 && len(args) != 2 {
				return clierr.UsageError("%s", msg.T("kind_and_id"))
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, err := readDocument(f, file)
			if err != nil {
				return err
			}
			kind, id := doc.String("kind"), doc.String("id")
			if len(args) == 2 {
				kind, id = args[0], args[1]
			}
			if id == "" {
				return clierr.UsageError("%s", msg.T("no_id_item"))
			}
			current, err := getContent(cmd.Context(), f, kind, id)
			if err != nil {
				return err
			}
			version := current["version"]
			if v, ok := doc.Int("version"); ok {
				version = v
			}
			// The update replaces the draft: start from the current values, then apply the file.
			payload := keepWritable(current, contentUpdateFields)
			changes := doc.APIFields()
			if unknown := unknownKeys(changes, contentUpdateFields); len(unknown) > 0 {
				return clierr.UsageError("%s", msg.T("unknown_keys", strings.Join(unknown, ", ")))
			}
			for key, value := range changes {
				payload[key] = value
			}
			payload["version"] = version
			up, err := newBodyUploader(f)
			if err != nil {
				return err
			}
			if strings.TrimSpace(doc.Body) != "" {
				body, format, err := prepareBody(cmd.Context(), f, doc, up)
				if err != nil {
					return err
				}
				payload["body"], payload["bodyFormat"] = body, format
			}
			change, err := call(cmd.Context(), f, http.MethodPatch, contentPath(kind, id), nil, payload)
			if err != nil {
				return err
			}
			if publish {
				// A published item's update is a revision; publish-update makes it public.
				action := "publish"
				if str(current, "status") == "PUBLISHED" {
					action = "publish-update"
				}
				if _, err = contentAction(cmd.Context(), f, kind, id, action, change["version"]); err != nil {
					return explainAltRequired(err, up, "the draft was updated")
				}
			}
			return printContent(cmd.Context(), f, "Updated", kind, id)
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "content file, - for stdin (required)")
	cmd.Flags().BoolVar(&publish, "publish", false, "publish after updating (a published item: publish the changes)")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func contentAction(ctx context.Context, f *cmdutil.Factory, kind, id, action string, version any) (map[string]any, error) {
	return call(ctx, f, http.MethodPost, contentPath(kind, id)+"/"+action, nil, map[string]any{"version": version})
}

func newContentActionCmd(f *cmdutil.Factory, action, short, verb string) *cobra.Command {
	var version int
	cmd := &cobra.Command{
		Use:     action + " <kind> <id>",
		Short:   short,
		Long:    short + ". It takes effect at once and does not ask first.\n<kind> is blog, news or page; `hsulab site content list` shows the IDs.",
		Example: "  hsulab site content " + action + " blog <id>\n  hsulab site content " + action + " blog <id> --version 7",
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			var v any = version
			if !cmd.Flags().Changed("version") {
				current, err := getContent(cmd.Context(), f, args[0], args[1])
				if err != nil {
					return err
				}
				v = current["version"]
			}
			change, err := contentAction(cmd.Context(), f, args[0], args[1], action, v)
			if err != nil {
				return explainAltRequired(err, nil, "")
			}
			// translate creates a new item (the other language); show that one.
			return printContent(cmd.Context(), f, verb, args[0], str(change, "id"))
		},
	}
	cmd.Flags().IntVar(&version, "version", 0, "the version you reviewed (default: the current one); a newer one is refused (exit 5)")
	return cmd
}

func newContentDeleteCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "delete <kind> <id>",
		Short: "Delete an item after reviewing what goes with it",
		Long: `Show what deleting the item removes (translations, slug history, links) and delete it
after confirmation. The website ties the deletion to the impact you were shown: if the item
changed in between, it refuses and you review again.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkKind(args[0]); err != nil {
				return err
			}
			path := contentPath(args[0], args[1])
			impact, err := call(cmd.Context(), f, http.MethodGet, path+"/deletion", nil, nil)
			if err != nil {
				return err
			}
			if err := confirmImpact(f, yes, impact); err != nil {
				return err
			}
			result, err := call(cmd.Context(), f, http.MethodPost, path+"/delete", nil,
				map[string]any{"version": impact["version"], "impactKey": impact["impactKey"]})
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"deleted": args[1], "result": result}, func(t *output.Table) {
				t.Field("Deleted", str(impact, "title"))
			})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

// confirmImpact shows a deletion impact (title and counts) and asks for confirmation.
func confirmImpact(f *cmdutil.Factory, yes bool, impact map[string]any) error {
	var lines []string
	if counts, ok := impact["counts"].(map[string]any); ok {
		for name, count := range counts {
			if n, ok := count.(float64); ok && n > 0 {
				lines = append(lines, fmt.Sprintf("  %s: %.0f", name, n))
			}
		}
	}
	question := msg.T("confirm_delete", str(impact, "title"))
	if len(lines) > 0 {
		question = msg.T("confirm_delete_with", str(impact, "title"), strings.Join(lines, "\n"))
	}
	return cmdutil.Confirm(f.IOStreams, yes, question)
}

func newContentPreviewCmd(f *cmdutil.Factory) *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "preview --file <post.md>",
		Short: "Render a content file the way the website will publish it (saves nothing)",
		Long: `Render a content file the way the website will publish it. Nothing is saved; local images
are uploaded so the preview shows them, and uploads no saved body uses are deleted after
24 hours.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			doc, err := readDocument(f, file)
			if err != nil {
				return err
			}
			up, err := newBodyUploader(f)
			if err != nil {
				return err
			}
			body, format, err := prepareBody(cmd.Context(), f, doc, up)
			if err != nil {
				return err
			}
			result, err := call(cmd.Context(), f, http.MethodPost, "/api/v1/content/preview", nil, map[string]any{"body": body, "bodyFormat": format})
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
	cmd.Flags().StringVar(&file, "file", "", "content file, - for stdin (required)")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

// printContent re-reads an item after a write (writes return only id and version) so the
// output always shows the stored state.
func printContent(ctx context.Context, f *cmdutil.Factory, verb, kind, id string) error {
	item, err := getContent(ctx, f, kind, id)
	if err != nil {
		return err
	}
	return printItem(f, verb, item)
}

func printItem(f *cmdutil.Factory, verb string, item map[string]any) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(item, func(t *output.Table) {
		t.Field(verb, fmt.Sprintf("%s (%s)", str(item, "title"), statusText(item)))
		t.Field("Version", str(item, "version"))
		t.Field("ID", str(item, "id"))
		revisionFields(t, item)
	})
}
