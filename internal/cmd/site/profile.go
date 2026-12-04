package site

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/site"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
	"github.com/ncku-hsulab/hsulab-cli/internal/richtext"
)

const profilePath = "/api/v1/profile"

// profileFields are the profile.md front-matter keys: the website's update body, without
// version (a CLI-local key, as for content files).
var profileFields = func() map[string]bool {
	fields := writable(site.OwnProfileUpdate{})
	delete(fields, "version")
	return fields
}()

// The largest photo the website accepts, before it crops and re-encodes it.
const maxPhotoBytes = 8 << 20

func newProfileCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "profile",
		Short: "Your own public page: details, biography and photos",
		Long: `Edit your own public page on the website (「我的公開頁」): name and title, contact
details, the biography with images, and your photos. Commands act on the signed-in account
only.

A profile file uses the website API's field names in its front matter; the Markdown or HTML
body is your biography (bioHtml), and bioHtmlEn holds the English one as HTML:

  ---
  version: 7               # from get --export; update refuses (exit 5) if it changed meanwhile
  displayName: 王小明
  title: 博士班研究生
  displayNameEn: Hsiao-Ming Wang
  titleEn: PhD student
  publicEmail: hm@example.edu
  websiteUrl: https://hm.example.edu
  office: 工程館 501
  researchInterests: 醫學影像、表徵學習
  bioHtmlEn: |
    <p>I work on medical imaging.</p>
  ---
  我研究醫學影像……

  ![實驗室合照](./lab.jpg)

Fields left out of the file keep their values; write null to clear one. An empty body keeps
the biography; ` + "`bioHtml: null`" + ` clears it. Local images are uploaded as for content files.
The page is public as soon as it is saved, so every image needs alt text (exit 6 otherwise).

Works (publications and blog posts) follow the authors set on each item: change them with
` + "`hsulab site publication`" + ` and ` + "`hsulab site content`" + `. Whether the profile is listed in the
directory, and its address, are set by administrators.`,
	}
	cmd.AddCommand(newProfileGetCmd(f), newProfileUpdateCmd(f), newProfileValidateCmd(f), newProfilePhotoCmd(f))
	return cmd
}

func getProfile(ctx context.Context, f *cmdutil.Factory) (map[string]any, error) {
	return call(ctx, f, http.MethodGet, profilePath, nil, nil)
}

func newProfileGetCmd(f *cmdutil.Factory) *cobra.Command {
	var export string
	cmd := &cobra.Command{
		Use:   "get",
		Short: "Show your public profile, or export it as profile.md",
		Example: `  hsulab site profile get
  hsulab site profile get --export profile.md`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			item, err := getProfile(cmd.Context(), f)
			if err != nil {
				return err
			}
			if export != "" {
				return exportProfile(f, item, export)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(item, func(t *output.Table) { profileTable(t, item) })
		},
	}
	cmd.Flags().StringVar(&export, "export", "", "write the profile as a file (front matter + HTML biography); - for stdout")
	return cmd
}

func profileTable(t *output.Table, item map[string]any) {
	for _, key := range []string{"displayName", "title", "displayNameEn", "titleEn", "publicEmail", "websiteUrl", "office"} {
		if v := str(item, key); v != "" {
			t.Field(key, v)
		}
	}
	page := str(item, "url")
	if page == "" {
		page = msg.T("profile_unlisted")
	}
	t.Field("page", page)
	photos, _ := item["photos"].(map[string]any)
	for _, kind := range []string{"avatar", "portrait"} {
		state := msg.T("profile_photo_none")
		if photo, ok := photos[kind].(map[string]any); ok {
			state = str(photo, "url")
		}
		t.Field(kind, state)
	}
	works, _ := item["works"].(map[string]any)
	publications, _ := works["publications"].([]any)
	posts, _ := works["posts"].([]any)
	t.Field("works", msg.T("profile_works", len(publications), len(posts)))
	t.Field("version", str(item, "version"))
}

func exportProfile(f *cmdutil.Factory, item map[string]any, path string) error {
	fields := keepWritable(item, profileFields)
	delete(fields, "bioHtml")
	fields["version"] = item["version"]
	data, err := RenderDocument(fields, str(item, "bioHtml"), "html")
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

// profileBody is one rich-text field of a profile file: the body (bioHtml) or bioHtmlEn.
type profileBody struct {
	field string
	html  string
}

// profileBodies reads a profile file: its API fields (unknown keys refused) and the rich-text
// fields it sets, converted to HTML but with local images not yet uploaded.
func profileBodies(doc *Document) (map[string]any, []profileBody, error) {
	payload := doc.APIFields()
	if unknown := unknownKeys(payload, profileFields); len(unknown) > 0 {
		return nil, nil, clierr.UsageError("%s", msg.T("unknown_keys", strings.Join(unknown, ", ")))
	}
	var bodies []profileBody
	if strings.TrimSpace(doc.Body) != "" {
		if _, set := payload["bioHtml"]; set {
			return nil, nil, clierr.UsageError("%s", msg.T("profile_bio_twice"))
		}
		html, format, err := doc.StoredBody()
		if err != nil {
			return nil, nil, err
		}
		if format != "RICH_HTML" {
			return nil, nil, clierr.UsageError("%s", msg.T("profile_body_format"))
		}
		bodies = append(bodies, profileBody{field: "bioHtml", html: html})
	} else if html, ok := payload["bioHtml"].(string); ok && strings.TrimSpace(html) != "" {
		bodies = append(bodies, profileBody{field: "bioHtml", html: html})
	}
	if html, ok := payload["bioHtmlEn"].(string); ok && strings.TrimSpace(html) != "" {
		bodies = append(bodies, profileBody{field: "bioHtmlEn", html: html})
	}
	return payload, bodies, nil
}

// checkProfile validates a profile file without uploading or saving: the rich-text rules,
// local image files and alt text (required, since the page is public when saved), and with
// remote the website's own sanitiser. It returns the report and whether everything passed.
func checkProfile(ctx context.Context, f *cmdutil.Factory, doc *Document, remote bool) (map[string]any, bool, error) {
	_, bodies, err := profileBodies(doc)
	if err != nil {
		return nil, false, err
	}
	schema, err := richtext.Embedded()
	if err != nil {
		return nil, false, err
	}
	result := map[string]any{}
	ok := true
	for _, body := range bodies {
		refs, problems, err := planImages(schema, body.html, doc.Dir)
		if err != nil {
			return nil, false, err
		}
		checked, err := withPlaceholders(body.html, refs)
		if err != nil {
			return nil, false, err
		}
		report := schema.Validate(checked, "RICH_HTML")
		report.Problems = append(append(problems, report.Problems...), missingAlt(refs)...)
		report.Warnings = nil // alt text is required here, reported as problems above
		report.OK = len(report.Problems) == 0
		entry := map[string]any{"local": report, "images": refs}
		if !report.OK {
			ok = false
		}
		if remote {
			server, err := call(ctx, f, http.MethodPost, "/api/v1/rich-text/validate", nil,
				map[string]any{"body": checked, "bodyFormat": "RICH_HTML"})
			if err != nil {
				return nil, false, err
			}
			ignorePlaceholders(server)
			entry["remote"] = server
			if serverOK, _ := server["ok"].(bool); !serverOK {
				ok = false
			}
		}
		result[body.field] = entry
	}
	return result, ok, nil
}

func missingAlt(refs []imageRef) []richtext.Problem {
	var problems []richtext.Problem
	for _, ref := range refs {
		if ref.Action != "refused" && strings.TrimSpace(ref.Alt) == "" {
			problems = append(problems, richtext.Problem{
				Kind: "image", Name: ref.Src, Path: ref.Path, Message: msg.T("profile_alt_needed"),
			})
		}
	}
	return problems
}

func printProfileCheck(f *cmdutil.Factory, result map[string]any, ok bool) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	if err := printer.Print(result, func(t *output.Table) {
		if len(result) == 0 {
			t.Field("bio", msg.T("profile_no_bio"))
		}
		for _, field := range []string{"bioHtml", "bioHtmlEn"} {
			entry, found := result[field].(map[string]any)
			if !found {
				continue
			}
			report, _ := entry["local"].(richtext.Report)
			if report.OK {
				t.Field(field, fmt.Sprintf("ok (%d characters)", report.TextChars))
			}
			for _, p := range report.Problems {
				t.Field(field+" "+p.Kind, problemLine(p))
			}
			refs, _ := entry["images"].([]imageRef)
			for _, ref := range refs {
				t.Field(fmt.Sprintf("%s image %d", field, ref.Position), imageLine(ref))
			}
			if remote, found := entry["remote"]; found {
				t.Field(field+" website check", fmt.Sprint(remote))
			}
		}
	}); err != nil {
		return err
	}
	if !ok {
		return &clierr.Error{Exit: clierr.ExitInvalid, Code: "content_rejected", Message: msg.T("richtext_rejected")}
	}
	return nil
}

func newProfileValidateCmd(f *cmdutil.Factory) *cobra.Command {
	var remote bool
	cmd := &cobra.Command{
		Use:   "validate <profile.md|->",
		Short: "Check a profile file without uploading or saving",
		Long: `Check a profile file's front-matter keys, its biographies (body and bioHtmlEn) against
the rich-text rules, its local image files, and that every image has alt text. Exits 6 when
there are problems. --remote also asks the website's sanitiser.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, err := readDocument(f, args[0])
			if err != nil {
				return err
			}
			result, ok, err := checkProfile(cmd.Context(), f, doc, remote)
			if err != nil {
				return err
			}
			return printProfileCheck(f, result, ok)
		},
	}
	cmd.Flags().BoolVar(&remote, "remote", false, "also validate with the website (requires sign-in)")
	return cmd
}

func newProfileUpdateCmd(f *cmdutil.Factory) *cobra.Command {
	var file string
	var dryRun bool
	cmd := &cobra.Command{
		Use:   "update [<profile.md>]",
		Short: "Save your public profile from a file; absent fields keep their values",
		Long: `Save your public profile from a file. Local images in the biography are uploaded first
(after the whole file passes the local check) and their paths rewritten to the uploads.
--dry-run checks the file, locally and with the website, without uploading or saving.`,
		Example: `  hsulab site profile get --export profile.md
  hsulab site profile update profile.md --dry-run
  hsulab site profile update profile.md`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				if file != "" && file != args[0] {
					return clierr.UsageError("%s", msg.T("profile_file_twice"))
				}
				file = args[0]
			}
			if file == "" {
				return clierr.UsageError("%s", msg.T("profile_file_needed"))
			}
			doc, err := readDocument(f, file)
			if err != nil {
				return err
			}
			result, ok, err := checkProfile(cmd.Context(), f, doc, dryRun)
			if err != nil {
				return err
			}
			if dryRun || !ok {
				return printProfileCheck(f, result, ok)
			}
			payload, bodies, err := profileBodies(doc)
			if err != nil {
				return err
			}
			// A file exported from an older version is refused before anything is uploaded.
			current, err := getProfile(cmd.Context(), f)
			if err != nil {
				return err
			}
			payload["version"] = current["version"]
			if v, ok := doc.Int("version"); ok {
				if strconv.Itoa(v) != fmt.Sprint(current["version"]) {
					return &clierr.Error{
						Exit: clierr.ExitConflict, Code: "conflict",
						Message: msg.T("profile_stale", v, current["version"]), Hint: msg.T("profile_conflict_hint"),
					}
				}
				payload["version"] = v
			}
			up, err := newBodyUploader(f)
			if err != nil {
				return err
			}
			for _, body := range bodies {
				rewritten, err := prepareRichHTML(cmd.Context(), f, up, body.html, doc.Dir, body.field)
				if err != nil {
					return err
				}
				payload[body.field] = rewritten
			}
			if _, err := call(cmd.Context(), f, http.MethodPatch, profilePath, nil, payload); err != nil {
				return explainProfileError(err, up)
			}
			item, err := getProfile(cmd.Context(), f)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(item, func(t *output.Table) {
				t.Field("Updated", str(item, "displayName"))
				profileTable(t, item)
			})
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "profile file, - for stdin (or pass it as the argument)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "check the file, also with the website, without uploading or saving")
	return cmd
}

// explainProfileError adds the next step to the website's usual refusals.
func explainProfileError(err error, up *uploader) error {
	err = explainAltRequired(err, up, "")
	var e *clierr.Error
	if errors.As(err, &e) {
		wrapped := *e
		switch e.Code {
		case "alt_required":
			wrapped.Message = msg.T("profile_alt_required") + strings.TrimPrefix(e.Message, msg.T("alt_required"))
			wrapped.Hint = msg.T("profile_alt_hint")
		case "conflict":
			wrapped.Hint = msg.T("profile_conflict_hint")
		default:
			return err
		}
		return &wrapped
	}
	return err
}

func newProfilePhotoCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "photo",
		Short: "Set or remove your avatar and portrait",
		Long: `Your avatar is square (shown in the directory, bylines and avatars) and your portrait is
3:4 (shown on your page). The website crops, resizes and re-encodes the image as WebP without
metadata. Without --crop it keeps the largest centered area at the photo's aspect ratio.`,
	}
	cmd.AddCommand(newProfilePhotoSetCmd(f), newProfilePhotoRemoveCmd(f))
	return cmd
}

func photoKind(kind string) error {
	if kind != "avatar" && kind != "portrait" {
		return clierr.UsageError("%s", msg.T("profile_bad_kind", kind))
	}
	return nil
}

// parseCrop reads "x,y,width,height" (fractions of the image) into the website's crop JSON.
func parseCrop(value string) (string, error) {
	parts := strings.Split(value, ",")
	if len(parts) != 4 {
		return "", clierr.UsageError("%s", msg.T("profile_bad_crop"))
	}
	keys := []string{"x", "y", "width", "height"}
	crop := map[string]float64{}
	for i, part := range parts {
		n, err := strconv.ParseFloat(strings.TrimSpace(part), 64)
		if err != nil || n < 0 || n > 1 || (i >= 2 && n == 0) {
			return "", clierr.UsageError("%s", msg.T("profile_bad_crop"))
		}
		crop[keys[i]] = n
	}
	data, err := json.Marshal(crop)
	return string(data), err
}

func newProfilePhotoSetCmd(f *cmdutil.Factory) *cobra.Command {
	var kind, crop string
	cmd := &cobra.Command{
		Use:   "set <image>",
		Short: "Upload your avatar or portrait",
		Example: `  hsulab site profile photo set me.jpg
  hsulab site profile photo set me.jpg --kind portrait --crop 0.2,0,0.5,1`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := photoKind(kind); err != nil {
				return err
			}
			cropJSON := ""
			if crop != "" {
				var err error
				if cropJSON, err = parseCrop(crop); err != nil {
					return err
				}
			}
			schema, err := richtext.Embedded()
			if err != nil {
				return err
			}
			file, problem := inspectImageFile(schema, args[0])
			if problem != nil {
				return problem.asError()
			}
			if file.Bytes > maxPhotoBytes {
				return &clierr.Error{
					Exit: clierr.ExitInvalid, Code: "payload_too_large",
					Message: msg.T("img_too_large", args[0], size(file.Bytes), size(maxPhotoBytes)),
				}
			}
			data, err := os.ReadFile(file.Path)
			if err != nil {
				return clierr.UsageError("%s", msg.T("read_file", args[0], err))
			}
			var body bytes.Buffer
			form := multipart.NewWriter(&body)
			header := textproto.MIMEHeader{}
			header.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename=%q`, filepath.Base(file.Path)))
			header.Set("Content-Type", file.MIME)
			part, err := form.CreatePart(header)
			if err != nil {
				return err
			}
			if _, err := part.Write(data); err != nil {
				return err
			}
			if cropJSON != "" {
				if err := form.WriteField("crop", cropJSON); err != nil {
					return err
				}
			}
			if err := form.Close(); err != nil {
				return err
			}
			client, err := f.Site()
			if err != nil {
				return err
			}
			out := map[string]any{}
			if err := client.Do(cmd.Context(), api.Request{
				Method: http.MethodPost, Path: profilePath + "/photos/" + kind,
				Body: &body, ContentType: form.FormDataContentType(),
			}, &out); err != nil {
				return uploadError(err, args[0], schema)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(out, func(t *output.Table) {
				t.Field("Set", str(out, "kind"))
				t.Field("url", str(out, "url"))
			})
		},
	}
	cmd.Flags().StringVar(&kind, "kind", "avatar", "avatar (square) or portrait (3:4)")
	cmd.Flags().StringVar(&crop, "crop", "", "area to keep as x,y,width,height fractions of the image (default: centered)")
	return cmd
}

func newProfilePhotoRemoveCmd(f *cmdutil.Factory) *cobra.Command {
	var kind string
	var yes bool
	cmd := &cobra.Command{
		Use:   "remove",
		Short: "Remove your avatar or portrait",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := photoKind(kind); err != nil {
				return err
			}
			if err := cmdutil.ConfirmCtx(cmd.Context(), f.IOStreams, yes, msg.T("profile_confirm_remove", kind)); err != nil {
				return err
			}
			out, err := call(cmd.Context(), f, http.MethodPost, profilePath+"/photos/"+kind+"/remove", nil, map[string]any{})
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(out, func(t *output.Table) { t.Field("Removed", str(out, "kind")) })
		},
	}
	cmd.Flags().StringVar(&kind, "kind", "avatar", "avatar or portrait")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}
