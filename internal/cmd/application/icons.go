package application

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// iconTypes are the image types the Portal accepts for icons, by file extension. The upload
// carries the file's own type; the Portal checks the bytes either way.
var iconTypes = map[string]string{".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp"}

// iconVersion is the If-Match value the Portal compares before replacing an icon: the current
// icon's ID, or "none".
func iconVersion(current *openapi_types.UUID) http.Header {
	value := "none"
	if current != nil {
		value = current.String()
	}
	return http.Header{"If-Match": {value}}
}

// iconText describes an icon for tables: its 圖示庫 preset, an uploaded image, or "-".
func iconText(id *openapi_types.UUID, preset *portal.IconPreset) string {
	switch {
	case preset != nil && preset.Color != nil:
		return preset.Icon + " " + *preset.Color
	case preset != nil && preset.GlyphColor != nil:
		return msg.T("icon_no_background_colored", preset.Icon, *preset.GlyphColor)
	case preset != nil:
		return msg.T("icon_no_background", preset.Icon)
	case id != nil:
		return msg.T("icon_image")
	}
	return "-"
}

// readIcon reads an image file for upload and its content type.
func readIcon(path string) ([]byte, string, error) {
	contentType, ok := iconTypes[strings.ToLower(filepath.Ext(path))]
	if !ok {
		return nil, "", &clierr.Error{Exit: clierr.ExitInvalid, Code: "unsupported_media_type", Message: msg.T("bad_icon_type", path)}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", clierr.UsageError("%s", err.Error())
	}
	return data, contentType, nil
}

// presetFlags are the 圖示庫 choice: a Hugeicons free glyph and the tile's color. A link's icon
// may instead have no background (link is true): the glyph is drawn on the link's chip, in the
// chip's text color or --glyph-color.
type presetFlags struct {
	link               bool
	icon, color, glyph string
	noBackground       bool
}

func (p *presetFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&p.icon, "icon", "", "Hugeicons free icon name, e.g. Home01Icon (find one with `hsulab app icon search`)")
	cmd.Flags().StringVar(&p.color, "color", "", "the tile's background as RRGGBB or \"#RRGGBB\"; the glyph color is derived from it")
	_ = cmd.MarkFlagRequired("icon")
	if p.link {
		cmd.Flags().BoolVar(&p.noBackground, "no-background", false, "no tile (透明): the glyph sits on the link's chip, in its text color")
		cmd.Flags().StringVar(&p.glyph, "glyph-color", "", "with --no-background: the glyph's color as RRGGBB or \"#RRGGBB\" (default: the chip's text color)")
		cmd.MarkFlagsOneRequired("color", "no-background")
		cmd.MarkFlagsMutuallyExclusive("color", "no-background")
		cmd.MarkFlagsMutuallyExclusive("color", "glyph-color")
	} else {
		_ = cmd.MarkFlagRequired("color")
	}
	_ = cmd.RegisterFlagCompletionFunc("icon", func(_ *cobra.Command, _ []string, prefix string) ([]string, cobra.ShellCompDirective) {
		var out []string
		for _, g := range iconCatalog() {
			if strings.HasPrefix(strings.ToLower(g.Name), strings.ToLower(prefix)) {
				out = append(out, g.Name)
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	})
}

var hexColor = regexp.MustCompile(`^[0-9A-Fa-f]{6}$`)

// colorValue adds the # a color may come without (an unquoted # starts a shell comment).
// Anything else goes as given for the Portal to judge.
func colorValue(value string) string {
	value = strings.TrimSpace(value)
	if hexColor.MatchString(value) {
		value = "#" + value
	}
	return strings.ToUpper(value)
}

// iconName is --icon as the Portal knows it: another case, or no Icon suffix, becomes the export
// name; an unknown name goes as given.
func (p *presetFlags) iconName() string { return canonicalIcon(strings.TrimSpace(p.icon)) }

// body is an app icon's preset request.
func (p *presetFlags) body() portal.ApplicationIconPreset {
	return portal.ApplicationIconPreset{Icon: p.iconName(), Color: colorValue(p.color)}
}

// linkBody is a link icon's preset request: a tile color, or none with an optional glyph color.
func (p *presetFlags) linkBody() portal.LinkIconPreset {
	out := portal.LinkIconPreset{Icon: p.iconName()}
	if p.noBackground {
		if p.glyph != "" {
			glyph := colorValue(p.glyph)
			out.GlyphColor = &glyph
		}
		return out
	}
	color := colorValue(p.color)
	out.Color = &color
	return out
}

// iconError adds where to find icon names to the Portal's refusal of an unknown one.
func iconError(err error) error {
	var e *clierr.Error
	if errors.As(err, &e) && e.Code == "unknown_icon" && e.Hint == "" {
		e.Hint = msg.T("hint_unknown_icon")
	}
	return err
}

//go:embed hugeicons.txt
var hugeiconsList string

// IconName is one glyph of 圖示庫: the name to pass to --icon, and its other names.
type IconName struct {
	Name    string   `json:"name"`
	Aliases []string `json:"aliases"`
}

var iconCatalog = sync.OnceValue(func() []IconName {
	var out []IconName
	scanner := bufio.NewScanner(strings.NewReader(hugeiconsList))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		names := strings.Fields(line)
		out = append(out, IconName{Name: names[0], Aliases: append([]string{}, names[1:]...)})
	}
	return out
})

// canonicalIcon is the export name for name when it differs only in case or a missing Icon
// suffix (home → HomeIcon); otherwise name itself.
func canonicalIcon(name string) string {
	want := strings.ToLower(name)
	if !strings.HasSuffix(want, "icon") {
		want += "icon"
	}
	for _, g := range iconCatalog() {
		for _, n := range append([]string{g.Name}, g.Aliases...) {
			if n == name {
				return name
			}
			if strings.ToLower(n) == want && strings.HasSuffix(n, "Icon") {
				return n
			}
		}
	}
	return name
}

// searchIcons keeps the glyphs whose names contain every word of the query, as 圖示庫 searches.
func searchIcons(query string) []IconName {
	var terms []string
	for _, word := range strings.FieldsFunc(strings.ToLower(query), func(r rune) bool { return r == ' ' || r == ',' }) {
		var b bytes.Buffer
		for _, r := range word {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
				b.WriteRune(r)
			}
		}
		if b.Len() > 0 {
			terms = append(terms, b.String())
		}
	}
	out := []IconName{}
	for _, g := range iconCatalog() {
		names := strings.ToLower(g.Name + " " + strings.Join(g.Aliases, " "))
		match := true
		for _, term := range terms {
			if !strings.Contains(names, term) {
				match = false
				break
			}
		}
		if match {
			out = append(out, g)
		}
	}
	return out
}

func newIconCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "icon",
		Short: "Set or remove an application's icon: an image, or a 圖示庫 glyph on a color",
		Example: `  hsulab app icon search server
  hsulab app icon set-preset grafana --icon DashboardSpeed01Icon --color 1D5FD1
  hsulab app icon set grafana ./grafana.png
  hsulab app icon remove grafana`,
	}
	set := &cobra.Command{
		Use:   "set <app> <file>",
		Short: "Upload an icon (PNG, JPEG or WebP, not animated; it is fitted into a square)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			data, contentType, err := readIcon(args[1])
			if err != nil {
				return err
			}
			svc, a, err := target(cmd, f, args[0])
			if err != nil {
				return err
			}
			out := &portal.ApplicationIconSaved{}
			if err := svc.client.Do(cmd.Context(), api.Request{
				Method: http.MethodPost, Path: appsPath + "/" + a.Id.String() + "/icon", Body: bytes.NewReader(data), ContentType: contentType, Header: iconVersion(a.IconId),
			}, out); err != nil {
				return err
			}
			return printDone(f, out, msg.T("label_icon_set"), a.Name)
		},
	}
	var preset presetFlags
	setPreset := &cobra.Command{
		Use:   "set-preset <app> --icon <name> --color <RRGGBB>",
		Short: "Use a 圖示庫 icon: a Hugeicons free glyph centered on a tile of the color",
		Long: `Use a 圖示庫 icon, as the dashboard's icon picker does: a Hugeicons free glyph centered on a
full tile of the color you pick. The glyph's color is derived from the background (a dark shade
on light colors, a light tint otherwise). Find names with ` + "`hsulab app icon search`" + `.`,
		Example: `  hsulab app icon set-preset grafana --icon DashboardSpeed01Icon --color 1D5FD1
  hsulab app icon set-preset wiki --icon book-open-01 --color "#1F7A4D"`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, a, err := target(cmd, f, args[0])
			if err != nil {
				return err
			}
			out := &portal.ApplicationIconSaved{}
			if err := svc.client.Do(cmd.Context(), api.Request{
				Method: http.MethodPost, Path: appsPath + "/" + a.Id.String() + "/icon/preset", Body: preset.body(), Header: iconVersion(a.IconId),
			}, out); err != nil {
				return iconError(err)
			}
			return printDone(f, out, msg.T("label_icon_set"), a.Name)
		},
	}
	preset.register(setPreset)
	var yes bool
	remove := &cobra.Command{
		Use:   "remove <app>",
		Short: "Remove the icon (the directory shows the name's first letter)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, a, err := target(cmd, f, args[0])
			if err != nil {
				return err
			}
			if a.IconId == nil {
				return &clierr.Error{Exit: clierr.ExitNotFound, Code: "no_icon", Message: msg.T("no_icon", a.Name)}
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_icon_remove", a.Name)); err != nil {
				return err
			}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: appsPath + "/" + a.Id.String() + "/icon/remove", Header: iconVersion(a.IconId)}, nil); err != nil {
				return err
			}
			return printDone(f, map[string]any{"id": a.Id, "icon": nil}, msg.T("label_icon_removed"), a.Name)
		},
	}
	remove.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.AddCommand(set, setPreset, remove, newIconSearchCmd(f))
	return cmd
}

func newIconSearchCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "search <words>...",
		Short: "Find 圖示庫 icon names (Hugeicons free icons) for --icon",
		Long: `List the Hugeicons free icons whose names contain every word, as the dashboard's 圖示庫
search does. The list ships with the CLI (the icon set the Portal uses); it needs no sign-in.
NAME is what --icon takes; ALSO lists other names of the same glyph.`,
		Example: `  hsulab app icon search server
  hsulab app icon search arrow down
  hsulab app icon search book -o json --jq '.[].name'`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			found := searchIcons(strings.Join(args, " "))
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(found, func(t *output.Table) {
				t.Header(msg.T("col_name"), msg.T("col_also"))
				for _, g := range found {
					t.Row(g.Name, strings.Join(g.Aliases, ", "))
				}
			})
		},
	}
}

// linkTarget resolves the application and link arguments of a link command.
func linkTarget(ctx context.Context, cmd *cobra.Command, f *cmdutil.Factory, appRef, linkRef string) (service, *portal.AdminApplication, *portal.ApplicationLink, error) {
	svc, a, err := target(cmd, f, appRef)
	if err != nil {
		return service{}, nil, nil, err
	}
	all, err := links(ctx, svc, a)
	if err != nil {
		return service{}, nil, nil, err
	}
	l, err := findLink(all, linkRef)
	return svc, a, l, err
}

func newLinkIconCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "icon",
		Short: "Set or remove a link's icon, shown before its label in 我的應用",
		Example: `  hsulab app links icon set-preset grafana 文件 --icon BookOpen01Icon --no-background
  hsulab app links icon upload grafana 文件 ./docs.png
  hsulab app links icon remove grafana 文件`,
	}
	linkPath := func(a *portal.AdminApplication, l *portal.ApplicationLink) string {
		return appsPath + "/" + a.Id.String() + "/links/" + l.Id.String() + "/icon"
	}
	upload := &cobra.Command{
		Use:   "upload <app> <link> <file>",
		Short: "Upload a link's icon (PNG, JPEG or WebP, as for an app icon)",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			data, contentType, err := readIcon(args[2])
			if err != nil {
				return err
			}
			svc, a, l, err := linkTarget(cmd.Context(), cmd, f, args[0], args[1])
			if err != nil {
				return err
			}
			out := &portal.ApplicationIconSaved{}
			if err := svc.client.Do(cmd.Context(), api.Request{
				Method: http.MethodPost, Path: linkPath(a, l), Body: bytes.NewReader(data), ContentType: contentType, Header: iconVersion(l.IconId),
			}, out); err != nil {
				return err
			}
			return printDone(f, out, msg.T("label_icon_set"), l.Label)
		},
	}
	preset := presetFlags{link: true}
	setPreset := &cobra.Command{
		Use:   "set-preset <app> <link> --icon <name> (--color <RRGGBB> | --no-background)",
		Short: "Use a 圖示庫 icon for a link, on a colored tile or with no background",
		Long: `Use a 圖示庫 icon (a Hugeicons free glyph) for a link. With --color it sits on a tile of that
color, as an app icon does. With --no-background (透明) only the glyph is drawn on the link's
chip, in the chip's text color (light and dark) or in --glyph-color. Find names with
` + "`hsulab app icon search`" + `.`,
		Example: `  hsulab app links icon set-preset grafana 文件 --icon BookOpen01Icon --color 1D5FD1
  hsulab app links icon set-preset grafana 文件 --icon BookOpen01Icon --no-background
  hsulab app links icon set-preset grafana 管理 --icon Settings01Icon --no-background --glyph-color C62A36`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, a, l, err := linkTarget(cmd.Context(), cmd, f, args[0], args[1])
			if err != nil {
				return err
			}
			out := &portal.ApplicationIconSaved{}
			if err := svc.client.Do(cmd.Context(), api.Request{
				Method: http.MethodPost, Path: linkPath(a, l) + "/preset", Body: preset.linkBody(), Header: iconVersion(l.IconId),
			}, out); err != nil {
				return iconError(err)
			}
			return printDone(f, out, msg.T("label_icon_set"), l.Label)
		},
	}
	preset.register(setPreset)
	var yes bool
	remove := &cobra.Command{
		Use:   "remove <app> <link>",
		Short: "Remove a link's icon",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, a, l, err := linkTarget(cmd.Context(), cmd, f, args[0], args[1])
			if err != nil {
				return err
			}
			if l.IconId == nil {
				return &clierr.Error{Exit: clierr.ExitNotFound, Code: "no_icon", Message: msg.T("no_icon", l.Label)}
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_icon_remove", l.Label)); err != nil {
				return err
			}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: linkPath(a, l) + "/remove", Header: iconVersion(l.IconId)}, nil); err != nil {
				return err
			}
			return printDone(f, map[string]any{"id": l.Id, "icon": nil}, msg.T("label_icon_removed"), l.Label)
		},
	}
	remove.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.AddCommand(upload, setPreset, remove)
	return cmd
}
