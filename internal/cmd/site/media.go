package site

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/site"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
	"github.com/ncku-hsulab/hsulab-cli/internal/richtext"
)

// placeholderSrc stands in for a local image that is not uploaded (validate): it has the
// shape of an upload URL, so the local check passes, and the website reports it as
// unavailable, which validate --remote ignores.
const placeholderSrc = "/media/content/c000000000000000000000000"

func newMediaCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "media",
		Short: "Images for rich-text bodies",
		Long: `Upload images for post, page and publication bodies. Bodies may only show images uploaded
to the website (src /media/content/<id>); external and data: URLs are refused.

Content files can simply reference local files, as ![描述](./figure.png) or
<img src="./figure.png" alt="…">: content and publication create/update upload them and
rewrite the src. Use media upload to get a URL for HTML you write yourself.`,
	}
	cmd.AddCommand(newMediaUploadCmd(f))
	return cmd
}

func newMediaUploadCmd(f *cmdutil.Factory) *cobra.Command {
	var alt string
	cmd := &cobra.Command{
		Use:   "upload <file>",
		Short: "Upload an image and print its URL (and an <img>/Markdown snippet with --alt)",
		Long: `Upload a JPEG, PNG, WebP, GIF, HEIC or AVIF image (at most 8 MB; SVG is not supported).
The website re-encodes it as WebP no larger than 2400 px and strips its metadata. The image
stays private to you until a saved body uses it; unused uploads are deleted after 24 hours.
It is visible to visitors only while a published item shows it.`,
		Example: `  hsulab site media upload figure.png --alt "Throughput of the new scheduler"
  hsulab site media upload photo.jpg --jq .url`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			schema, err := richtext.Embedded()
			if err != nil {
				return err
			}
			alt = strings.Join(strings.Fields(alt), " ")
			if n := utf8.RuneCountInString(alt); n > schema.Images.AltChars {
				return clierr.UsageError("--alt is %d characters; the limit is %d", n, schema.Images.AltChars)
			}
			file, problem := inspectImageFile(schema, args[0])
			if problem != nil {
				return problem.asError()
			}
			up := newUploader(f, schema)
			uploaded, err := up.upload(cmd.Context(), file, args[0])
			if err != nil {
				return err
			}
			result := map[string]any{"id": uploaded.Id, "url": uploaded.Url, "width": uploaded.Width, "height": uploaded.Height}
			if alt != "" {
				result["alt"] = alt
				result["html"] = imgSnippet(uploaded, alt)
				result["markdown"] = fmt.Sprintf("![%s](%s)", markdownAlt(alt), uploaded.Url)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(result, func(t *output.Table) {
				t.Field("ID", uploaded.Id)
				t.Field("URL", uploaded.Url)
				t.Field("Size", fmt.Sprintf("%d × %d", uploaded.Width, uploaded.Height))
				if alt != "" {
					t.Field("HTML", imgSnippet(uploaded, alt))
					t.Field("Markdown", fmt.Sprintf("![%s](%s)", markdownAlt(alt), uploaded.Url))
				}
			})
		},
	}
	cmd.Flags().StringVar(&alt, "alt", "", "alternative text: also print a ready <img> and Markdown snippet")
	return cmd
}

func imgSnippet(m site.MediaUpload, alt string) string {
	return fmt.Sprintf(`<img src="%s" alt="%s" width="%d" height="%d">`, html.EscapeString(m.Url), html.EscapeString(alt), m.Width, m.Height)
}

func markdownAlt(alt string) string {
	return strings.NewReplacer(`\`, `\\`, `[`, `\[`, `]`, `\]`).Replace(alt)
}

// imageFile is a local image checked against the upload rules.
type imageFile struct {
	Path   string // absolute, symlinks resolved: the deduplication key
	Bytes  int64
	Format string // jpeg, png, …
	MIME   string
}

// imageProblem is a local image that cannot be uploaded.
type imageProblem struct {
	code    string
	src     string
	message string
}

func (p *imageProblem) asError() error {
	return &clierr.Error{Exit: clierr.ExitInvalid, Code: p.code, Message: p.message}
}

// inspectImageFile checks that path is a regular file within the size limit and in an
// accepted format. The website checks again; this only avoids uploads that cannot succeed.
func inspectImageFile(schema *richtext.Schema, path string) (imageFile, *imageProblem) {
	fail := func(code, format string, args ...any) (imageFile, *imageProblem) {
		return imageFile{}, &imageProblem{code: code, src: path, message: fmt.Sprintf(format, args...)}
	}
	abs, err := filepath.Abs(path)
	if err == nil {
		if resolved, rerr := filepath.EvalSymlinks(abs); rerr == nil {
			abs = resolved
		}
	}
	info, err := os.Stat(abs)
	switch {
	case err != nil:
		return fail("image_not_found", "image %s: no such file", path)
	case !info.Mode().IsRegular():
		return fail("image_not_found", "image %s is not a regular file", path)
	case info.Size() > schema.Images.Upload.MaxBytes:
		return fail("payload_too_large", "image %s is %s; the website accepts at most %s", path, size(info.Size()), size(schema.Images.Upload.MaxBytes))
	case info.Size() == 0:
		return fail("unsupported_media_type", "image %s is empty", path)
	}
	head := make([]byte, 512)
	file, err := os.Open(abs)
	if err != nil {
		return fail("image_not_found", "image %s: %v", path, err)
	}
	n, _ := io.ReadFull(file, head)
	_ = file.Close()
	format := sniffImage(head[:n])
	if format == "svg" {
		return fail("unsupported_media_type", "image %s is SVG, which the website does not accept; export it as PNG", path)
	}
	if format == "" || !slices.Contains(schema.Images.Upload.Formats, format) {
		return fail("unsupported_media_type", "image %s is not a supported image (accepted: %s)", path, strings.Join(schema.Images.Upload.Formats, ", "))
	}
	return imageFile{Path: abs, Bytes: info.Size(), Format: format, MIME: "image/" + format}, nil
}

// sniffImage names the format of an image from its first bytes.
func sniffImage(head []byte) string {
	switch {
	case bytes.HasPrefix(head, []byte{0xff, 0xd8, 0xff}):
		return "jpeg"
	case bytes.HasPrefix(head, []byte("\x89PNG\r\n\x1a\n")):
		return "png"
	case bytes.HasPrefix(head, []byte("GIF87a")), bytes.HasPrefix(head, []byte("GIF89a")):
		return "gif"
	case len(head) >= 12 && string(head[:4]) == "RIFF" && string(head[8:12]) == "WEBP":
		return "webp"
	case len(head) >= 12 && string(head[4:8]) == "ftyp":
		// ISO base media: the major brand, then compatible brands, until the box ends.
		end := int(head[0])<<24 | int(head[1])<<16 | int(head[2])<<8 | int(head[3])
		end = min(max(end, 12), len(head))
		var brands []string
		for i := 8; i+4 <= end; i += 4 {
			if i != 12 { // bytes 12–16 are the minor version
				brands = append(brands, string(head[i:i+4]))
			}
		}
		for _, b := range brands {
			if b == "avif" || b == "avis" {
				return "avif"
			}
		}
		for _, b := range brands {
			switch b {
			case "heic", "heix", "hevc", "hevx", "heim", "heis", "mif1", "msf1":
				return "heic"
			}
		}
	}
	text := strings.ToLower(strings.TrimSpace(string(bytes.TrimPrefix(head, []byte("\xef\xbb\xbf")))))
	if strings.HasPrefix(text, "<") && strings.Contains(text, "<svg") {
		return "svg"
	}
	return ""
}

func size(n int64) string {
	if n >= 1<<20 {
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d KB", (n+1023)/1024)
}

// uploader uploads local images once per run and remembers what each upload came from.
type uploader struct {
	f      *cmdutil.Factory
	schema *richtext.Schema
	client *api.Client
	byPath map[string]site.MediaUpload
	labels map[string]string // upload id → src as written, for alt_required messages
}

func newUploader(f *cmdutil.Factory, schema *richtext.Schema) *uploader {
	return &uploader{f: f, schema: schema, byPath: map[string]site.MediaUpload{}, labels: map[string]string{}}
}

func (u *uploader) upload(ctx context.Context, file imageFile, label string) (site.MediaUpload, error) {
	if done, ok := u.byPath[file.Path]; ok {
		return done, nil
	}
	if u.client == nil {
		client, err := u.f.Site()
		if err != nil {
			return site.MediaUpload{}, err
		}
		u.client = client
	}
	data, err := os.ReadFile(file.Path)
	if err != nil {
		return site.MediaUpload{}, clierr.UsageError("read %s: %v", label, err)
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	header := textproto.MIMEHeader{}
	header.Set("Content-Disposition", fmt.Sprintf(`form-data; name=%q; filename=%q`, u.schema.Images.Upload.Field, filepath.Base(file.Path)))
	header.Set("Content-Type", file.MIME)
	part, err := form.CreatePart(header)
	if err != nil {
		return site.MediaUpload{}, err
	}
	if _, err := part.Write(data); err != nil {
		return site.MediaUpload{}, err
	}
	if err := form.Close(); err != nil {
		return site.MediaUpload{}, err
	}
	var out site.MediaUpload
	err = u.client.Do(ctx, api.Request{
		Method: http.MethodPost, Path: u.schema.Images.Upload.Path,
		Body: &body, ContentType: form.FormDataContentType(),
	}, &out)
	if err != nil {
		return site.MediaUpload{}, uploadError(err, label, u.schema)
	}
	if !u.schema.IsMediaSrc(out.Url) {
		return site.MediaUpload{}, fmt.Errorf("upload %s: the website returned an unexpected image URL %q", label, out.Url)
	}
	u.byPath[file.Path] = out
	u.labels[out.Id] = label
	cmdutil.Status(u.f.IOStreams, "Uploaded %s → %s (%d × %d)", label, out.Url, out.Width, out.Height)
	return out, nil
}

// uploadError names the file in an upload failure and suggests the fix for the usual causes;
// the code and exit status stay the server's.
func uploadError(err error, label string, schema *richtext.Schema) error {
	var e *clierr.Error
	if !errors.As(err, &e) || e.Code == "network_error" {
		return err
	}
	wrapped := *e
	wrapped.Message = fmt.Sprintf("upload %s: %s", label, e.Message)
	switch e.Code {
	case "payload_too_large":
		wrapped.Hint = fmt.Sprintf("the website accepts images up to %s; resize or compress the file", size(schema.Images.Upload.MaxBytes))
	case "unsupported_media_type":
		wrapped.Hint = "use " + strings.Join(schema.Images.Upload.Formats, ", ") + " (SVG is not supported; export it as PNG)"
	case "rate_limited":
		limit := "uploads are limited to 60 per hour and 100 not yet used by any item"
		if e.Hint != "" {
			wrapped.Hint = e.Hint + "; " + limit
		} else {
			wrapped.Hint = limit
		}
	}
	return &wrapped
}

// imageRef is one image of a body and what the CLI does with it.
type imageRef struct {
	Field    string `json:"field,omitempty"` // publication bodyEn; empty for the main body
	Position int    `json:"position"`
	Path     string `json:"path"`
	Src      string `json:"src"`
	Alt      string `json:"alt"`
	Action   string `json:"action"` // keep (already uploaded), upload, refused
	File     string `json:"file,omitempty"`
	Bytes    int64  `json:"bytes,omitempty"`
	Format   string `json:"format,omitempty"`

	local bool // a local file path, uploadable or not
	file  imageFile
}

// planImages inspects the images of a stored HTML body. Local files (relative to dir, or
// absolute) are checked for upload; problems with them are returned as rich-text problems
// so they are reported with the rest of the validation.
func planImages(schema *richtext.Schema, body, dir string) ([]imageRef, []richtext.Problem, error) {
	images, err := richtext.Images(body)
	if err != nil {
		return nil, nil, err
	}
	refs := make([]imageRef, 0, len(images))
	var problems []richtext.Problem
	for _, img := range images {
		ref := imageRef{Position: img.Position, Path: img.Path, Src: img.Src, Alt: img.Alt}
		switch schema.ClassifySrc(img.Src) {
		case richtext.SrcMedia:
			ref.Action = "keep"
		case richtext.SrcExternal:
			ref.Action = "refused" // the validator explains it
		case richtext.SrcLocal:
			if strings.TrimSpace(img.Src) == "" {
				ref.Action = "refused"
				break
			}
			ref.local = true
			file, problem := inspectImageFile(schema, localImagePath(img.Src, dir))
			if problem != nil {
				ref.Action = "refused"
				problems = append(problems, richtext.Problem{Kind: "image", Name: img.Src, Path: img.Path, Message: strings.Replace(problem.message, problem.src, img.Src, 1)})
				break
			}
			ref.Action, ref.File, ref.Bytes, ref.Format, ref.file = "upload", file.Path, file.Bytes, file.Format, file
		}
		refs = append(refs, ref)
	}
	return refs, problems, nil
}

// localImagePath resolves a src naming a local file. Markdown percent-encodes spaces and
// non-ASCII characters in image destinations, so an encoded name is decoded when the literal
// one does not exist.
func localImagePath(src, dir string) string {
	resolve := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(dir, filepath.FromSlash(p))
	}
	literal := resolve(strings.TrimSpace(src))
	if _, err := os.Stat(literal); err == nil {
		return literal
	}
	if decoded, err := url.PathUnescape(strings.TrimSpace(src)); err == nil {
		return resolve(decoded)
	}
	return literal
}

// withPlaceholders returns body with every local image pointing at placeholderSrc, so the
// validator checks everything else about it (problems with the file are reported by
// planImages).
func withPlaceholders(body string, refs []imageRef) (string, error) {
	upload := map[int]bool{}
	for _, ref := range refs {
		upload[ref.Position] = ref.local
	}
	return richtext.RewriteImages(body, func(img richtext.Image) (richtext.Replacement, bool) {
		return richtext.Replacement{Src: placeholderSrc}, upload[img.Position]
	})
}

// uploadImages uploads the planned local images and rewrites their src, width and height.
func uploadImages(ctx context.Context, up *uploader, body string, refs []imageRef) (string, error) {
	uploads := map[int]site.MediaUpload{}
	for _, ref := range refs {
		if ref.Action != "upload" {
			continue
		}
		done, err := up.upload(ctx, ref.file, ref.Src)
		if err != nil {
			return "", err
		}
		uploads[ref.Position] = done
	}
	if len(uploads) == 0 {
		return body, nil
	}
	return richtext.RewriteImages(body, func(img richtext.Image) (richtext.Replacement, bool) {
		done, ok := uploads[img.Position]
		return richtext.Replacement{Src: done.Url, Width: done.Width, Height: done.Height}, ok
	})
}

// warnMissingAlt tells people about images that will block publishing.
func warnMissingAlt(f *cmdutil.Factory, refs []imageRef) {
	for _, ref := range refs {
		if ref.Action != "refused" && strings.TrimSpace(ref.Alt) == "" {
			where := ""
			if ref.Field != "" {
				where = " in " + ref.Field
			}
			cmdutil.Status(f.IOStreams, "warning: image %d%s (%s) has no alt text; drafts may omit it, but publishing is refused until every image has one", ref.Position, where, ref.Src)
		}
	}
}

// explainAltRequired turns the website's alt_required refusal into a message that names the
// images (by the file they were uploaded from where known). saved says what already happened,
// e.g. "the draft was saved (id …)".
func explainAltRequired(err error, up *uploader, saved string) error {
	var e *clierr.Error
	if !errors.As(err, &e) || e.Code != "alt_required" {
		return err
	}
	var details struct {
		Images []struct {
			ID       string `json:"id"`
			Position int    `json:"position"`
			Field    string `json:"field"`
		} `json:"images"`
	}
	if raw, ok := e.Details.(json.RawMessage); ok {
		_ = json.Unmarshal(raw, &details)
	}
	var names []string
	for _, img := range details.Images {
		name := fmt.Sprintf("image %d", img.Position)
		if img.Field == "bodyEn" {
			name += " of bodyEn"
		}
		label := "/media/content/" + img.ID
		if up != nil && up.labels[img.ID] != "" {
			label = up.labels[img.ID]
		}
		names = append(names, fmt.Sprintf("%s (%s)", name, label))
	}
	wrapped := *e
	wrapped.Message = "publishing needs alt text for every image"
	if len(names) > 0 {
		wrapped.Message += "; missing for " + strings.Join(names, ", ")
	}
	wrapped.Hint = `add alt text (Markdown ![描述](./figure.png), HTML <img src="…" alt="描述">), then update and publish again`
	if saved != "" {
		wrapped.Hint = saved + "; " + wrapped.Hint
	}
	return &wrapped
}
