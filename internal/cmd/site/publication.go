package site

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

const publicationsPath = "/api/v1/publications"

func publicationPath(id string) string { return publicationsPath + "/" + url.PathEscape(id) }

func newPublicationCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "publication",
		Aliases: []string{"publications", "pub"},
		Short:   "Papers, research updates and projects",
		Long: `Create and manage publications. A publication file uses the API's field names in its
front matter; the Markdown/HTML body becomes the publication's description:

  ---
  title: Efficient sparse attention on edge GPUs
  type: CONFERENCE_PAPER   # JOURNAL_ARTICLE, CONFERENCE_PAPER, RESEARCH, RESEARCH_UPDATE, PROJECT
  venue: MLSys 2026
  year: 2026
  doi: 10.1145/1234567.8901234   # or null
  authors:
    - memberId: 2f0c…
    - externalName: Jane Doe
  codeUrl: https://github.com/ncku-hsulab/sparse-attn
  ---
  We present …

Paper types need a venue and at least one author. ` + "`hsulab site publication doi`" + ` looks up
metadata by DOI or title before you write the file.

Local images in the body (and in an HTML bodyEn field) are uploaded on create and update,
as for content; publishing needs alt text on every image.`,
	}
	cmd.AddCommand(newPublicationListCmd(f), newPublicationGetCmd(f), newPublicationCreateCmd(f), newPublicationUpdateCmd(f),
		newPublicationActionCmd(f, "publish"), newPublicationActionCmd(f, "unpublish"), newShowcaseCmd(f),
		newPublicationDeleteCmd(f), newDoiCmd(f), newConfirmDoiCmd(f), newMembersCmd(f), newAuthorLinkCmd(f))
	return cmd
}

func newPublicationListCmd(f *cmdutil.Factory) *cobra.Command {
	var query, status, pubType, sort string
	var showcase, mine, all bool
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List publications",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			params := url.Values{}
			set := func(key, value string) {
				if value != "" {
					params.Set(key, value)
				}
			}
			set("query", query)
			set("status", status)
			set("type", pubType)
			set("sort", sort)
			if showcase {
				params.Set("showcase", "true")
			}
			if mine {
				params.Set("mine", "true")
			}
			items, err := paginate(cmd.Context(), f, publicationsPath, params, all)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(items, func(t *output.Table) {
				t.Header("YEAR", "TYPE", "STATUS", "TITLE", "VENUE", "ID")
				for _, item := range items {
					t.Row(str(item, "year"), str(item, "type"), str(item, "status"), str(item, "title"), str(item, "venue"), str(item, "id"))
				}
			})
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&query, "query", "", "search titles, venues and DOIs")
	flags.StringVar(&status, "status", "", "DRAFT or PUBLISHED")
	flags.StringVar(&pubType, "type", "", "publication type")
	flags.StringVar(&sort, "sort", "", "sort order accepted by the website")
	flags.BoolVar(&showcase, "showcase", false, "only showcased publications")
	flags.BoolVar(&mine, "mine", false, "only publications you author")
	flags.BoolVar(&all, "all", false, "every publication; without it only the first page")
	return cmd
}

func getPublication(ctx context.Context, f *cmdutil.Factory, id string) (map[string]any, error) {
	return call(ctx, f, http.MethodGet, publicationPath(id), nil, nil)
}

func newPublicationGetCmd(f *cmdutil.Factory) *cobra.Command {
	var export string
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Show a publication, or export it as an editable file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			item, err := getPublication(cmd.Context(), f, args[0])
			if err != nil {
				return err
			}
			if export != "" {
				fields := keepWritable(item, publicationUpdateFields)
				for _, key := range []string{"version", "body"} {
					delete(fields, key)
				}
				for _, key := range []string{"id", "version", "status"} {
					fields[key] = item[key]
				}
				data, err := RenderDocument(fields, str(item, "body"), "html")
				if err != nil {
					return err
				}
				if export == "-" {
					_, err := f.IOStreams.Out.Write(data)
					return err
				}
				return writeFile(export, data)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(item, func(t *output.Table) {
				for _, key := range []string{"title", "type", "venue", "year", "doi", "status", "version", "id"} {
					if v := str(item, key); v != "" {
						t.Field(key, v)
					}
				}
			})
		},
	}
	cmd.Flags().StringVar(&export, "export", "", "write the publication as a file (front matter + HTML body); - for stdout")
	return cmd
}

// publicationPayload builds the request from a file: front matter plus the converted body.
// Local images in the body (and in an HTML bodyEn front-matter field) are uploaded, after the
// unknown-key check, so a typo never costs an upload.
func publicationPayload(ctx context.Context, f *cmdutil.Factory, doc *Document, up *uploader, allowed map[string]bool) (map[string]any, error) {
	payload := doc.APIFields()
	if unknown := unknownKeys(payload, allowed); len(unknown) > 0 {
		return nil, clierr.UsageError("%s", msg.T("unknown_keys", strings.Join(unknown, ", ")))
	}
	if strings.TrimSpace(doc.Body) != "" {
		body, format, err := prepareBody(ctx, f, doc, up)
		if err != nil {
			return nil, err
		}
		if format != "RICH_HTML" {
			return nil, clierr.UsageError("%s", msg.T("publication_body_format"))
		}
		payload["body"] = body
	}
	if bodyEn, ok := payload["bodyEn"].(string); ok && strings.TrimSpace(bodyEn) != "" {
		rewritten, err := prepareRichHTML(ctx, f, up, bodyEn, doc.Dir, "bodyEn")
		if err != nil {
			return nil, err
		}
		payload["bodyEn"] = rewritten
	}
	return payload, nil
}

func newPublicationCreateCmd(f *cmdutil.Factory) *cobra.Command {
	var file string
	var publish bool
	cmd := &cobra.Command{
		Use:   "create --file <paper.md>",
		Short: "Create a draft publication from a file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			doc, err := readDocument(f, file)
			if err != nil {
				return err
			}
			up, err := newBodyUploader(f)
			if err != nil {
				return err
			}
			payload, err := publicationPayload(cmd.Context(), f, doc, up, publicationCreateFields)
			if err != nil {
				return err
			}
			if _, ok := payload["doi"]; !ok {
				payload["doi"] = nil
			}
			change, err := call(cmd.Context(), f, http.MethodPost, publicationsPath, nil, payload)
			if err != nil {
				return err
			}
			if publish {
				id := str(change, "id")
				if change, err = publicationAction(cmd.Context(), f, id, "publish", change["version"]); err != nil {
					return explainAltRequired(err, up, "the draft was created (id "+id+")")
				}
			}
			return printPublication(cmd.Context(), f, "Created", str(change, "id"))
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "publication file, - for stdin (required)")
	cmd.Flags().BoolVar(&publish, "publish", false, "publish immediately after creating")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func newPublicationUpdateCmd(f *cmdutil.Factory) *cobra.Command {
	var file string
	var publish bool
	cmd := &cobra.Command{
		Use:   "update [<id>] --file <paper.md>",
		Short: "Update a publication from a file; absent fields keep their values",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, err := readDocument(f, file)
			if err != nil {
				return err
			}
			id := doc.String("id")
			if len(args) == 1 {
				id = args[0]
			}
			if id == "" {
				return clierr.UsageError("%s", msg.T("no_id_publication"))
			}
			current, err := getPublication(cmd.Context(), f, id)
			if err != nil {
				return err
			}
			up, err := newBodyUploader(f)
			if err != nil {
				return err
			}
			changes, err := publicationPayload(cmd.Context(), f, doc, up, publicationUpdateFields)
			if err != nil {
				return err
			}
			// The update replaces the record: start from the current values, then apply the file.
			payload := keepWritable(current, publicationUpdateFields)
			for key, value := range changes {
				payload[key] = value
			}
			payload["version"] = current["version"]
			if v, ok := doc.Int("version"); ok {
				payload["version"] = v
			}
			change, err := call(cmd.Context(), f, http.MethodPatch, publicationPath(id), nil, payload)
			if err != nil {
				return err
			}
			if publish {
				if _, err = publicationAction(cmd.Context(), f, id, "publish", change["version"]); err != nil {
					return explainAltRequired(err, up, "the publication was updated")
				}
			}
			return printPublication(cmd.Context(), f, "Updated", id)
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "publication file, - for stdin (required)")
	cmd.Flags().BoolVar(&publish, "publish", false, "publish after updating")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func publicationAction(ctx context.Context, f *cmdutil.Factory, id, action string, version any) (map[string]any, error) {
	return call(ctx, f, http.MethodPost, publicationPath(id)+"/"+action, nil, map[string]any{"version": version})
}

func newPublicationActionCmd(f *cmdutil.Factory, action string) *cobra.Command {
	return &cobra.Command{
		Use:   action + " <id>",
		Short: strings.ToUpper(action[:1]) + action[1:] + " a publication",
		Long:  strings.ToUpper(action[:1]) + action[1:] + " a publication. It takes effect at once and does not ask first.\n`hsulab site publication list` shows the IDs.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			current, err := getPublication(cmd.Context(), f, args[0])
			if err != nil {
				return err
			}
			if _, err := publicationAction(cmd.Context(), f, args[0], action, current["version"]); err != nil {
				return explainAltRequired(err, nil, "")
			}
			return printPublication(cmd.Context(), f, strings.ToUpper(action[:1])+action[1:]+"ed", args[0])
		},
	}
}

func newShowcaseCmd(f *cmdutil.Factory) *cobra.Command {
	var off bool
	cmd := &cobra.Command{
		Use:   "showcase <id>",
		Short: "Feature a publication on the home page (editors); --off removes it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			current, err := getPublication(cmd.Context(), f, args[0])
			if err != nil {
				return err
			}
			if _, err := call(cmd.Context(), f, http.MethodPost, publicationPath(args[0])+"/showcase", nil,
				map[string]any{"version": current["version"], "showcased": !off}); err != nil {
				return err
			}
			return printPublication(cmd.Context(), f, "Showcase "+strconv.FormatBool(!off), args[0])
		},
	}
	cmd.Flags().BoolVar(&off, "off", false, "remove from the showcase")
	return cmd
}

func newPublicationDeleteCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "delete <id>",
		Short: "Delete a publication after reviewing what goes with it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			impact, err := call(cmd.Context(), f, http.MethodGet, publicationPath(args[0])+"/deletion", nil, nil)
			if err != nil {
				return err
			}
			if err := confirmImpact(f, yes, impact); err != nil {
				return err
			}
			result, err := call(cmd.Context(), f, http.MethodPost, publicationPath(args[0])+"/delete", nil,
				map[string]any{"version": impact["version"], "impactKey": impact["impactKey"]})
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"deleted": args[0], "result": result}, func(t *output.Table) {
				t.Field("Deleted", str(impact, "title"))
			})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

func newDoiCmd(f *cmdutil.Factory) *cobra.Command {
	var title string
	cmd := &cobra.Command{
		Use:   "doi [<doi>]",
		Short: "Look up publication metadata by DOI, or find a DOI by --title",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params := url.Values{}
			switch {
			case len(args) == 1 && title == "":
				params.Set("doi", args[0])
			case len(args) == 0 && title != "":
				params.Set("title", title)
			default:
				return clierr.UsageError("%s", msg.T("doi_or_title"))
			}
			result, err := call(cmd.Context(), f, http.MethodGet, publicationsPath+"/doi", params, nil)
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
	cmd.Flags().StringVar(&title, "title", "", "find the DOI of a paper by its title")
	return cmd
}

func newConfirmDoiCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "confirm-doi <id>",
		Short: "Mark a publication's DOI as checked against its metadata",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			current, err := getPublication(cmd.Context(), f, args[0])
			if err != nil {
				return err
			}
			if _, err := call(cmd.Context(), f, http.MethodPost, publicationPath(args[0])+"/doi-confirm", nil, map[string]any{"version": current["version"]}); err != nil {
				return err
			}
			return printPublication(cmd.Context(), f, "DOI confirmed", args[0])
		},
	}
}

func newMembersCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "members",
		Short: "List lab members that can be linked as authors (memberId values)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := f.Site()
			if err != nil {
				return err
			}
			var result any
			if err := client.Do(cmd.Context(), apiGet(publicationsPath+"/members"), &result); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(result, nil)
		},
	}
}

func newAuthorLinkCmd(f *cmdutil.Factory) *cobra.Command {
	var unlink bool
	cmd := &cobra.Command{
		Use:   "link-author <id> <position> [<member-id>]",
		Short: "Link the author at a position (1-based) to a lab member, or --unlink",
		Args:  cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			position, err := strconv.Atoi(args[1])
			if err != nil || position < 1 {
				return clierr.UsageError("%s", msg.T("bad_position"))
			}
			current, err := getPublication(cmd.Context(), f, args[0])
			if err != nil {
				return err
			}
			body := map[string]any{"version": current["version"], "position": position}
			switch {
			case unlink && len(args) == 2:
				body["action"] = "unlink"
			case !unlink && len(args) == 3:
				body["action"], body["memberId"] = "link", args[2]
			default:
				return clierr.UsageError("%s", msg.T("member_or_unlink"))
			}
			if _, err := call(cmd.Context(), f, http.MethodPost, publicationPath(args[0])+"/author-links", nil, body); err != nil {
				return err
			}
			return printPublication(cmd.Context(), f, "Authors updated", args[0])
		},
	}
	cmd.Flags().BoolVar(&unlink, "unlink", false, "remove the member link from the author")
	return cmd
}

func printPublication(ctx context.Context, f *cmdutil.Factory, verb, id string) error {
	item, err := getPublication(ctx, f, id)
	if err != nil {
		return err
	}
	return printItem(f, verb, item)
}
