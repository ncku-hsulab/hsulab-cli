// Package output renders command results as tables for people or as JSON/YAML for programs.
//
// Every command hands the printer the same value it would serialize, plus an optional table
// view. Machine formats always print the full value, so scripts never depend on table layout.
package output

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/itchyny/gojq"
	"github.com/mattn/go-runewidth"
	"go.yaml.in/yaml/v3"

	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// Format names an output encoding.
type Format string

const (
	FormatTable Format = "table"
	FormatJSON  Format = "json"
	FormatYAML  Format = "yaml"
)

// Formats lists the accepted --output values.
var Formats = []string{string(FormatTable), string(FormatJSON), string(FormatYAML)}

// Options are the user's output flags.
type Options struct {
	Format string
	JQ     string
}

// Printer writes results in the selected format.
type Printer struct {
	out    io.Writer
	format Format
	jq     *gojq.Code
	tty    bool
}

// New validates the options and picks a default: tables on a terminal, JSON otherwise.
func New(streams *iostreams.IOStreams, opts Options) (*Printer, error) {
	format := Format(opts.Format)
	if format == "" {
		format = FormatJSON
		if streams.IsStdoutTTY() && opts.JQ == "" {
			format = FormatTable
		}
	}
	switch format {
	case FormatTable, FormatJSON, FormatYAML:
	default:
		return nil, fmt.Errorf("unknown output format %q (use %s)", opts.Format, strings.Join(Formats, ", "))
	}
	p := &Printer{out: streams.Out, format: format, tty: streams.IsStdoutTTY()}
	if opts.JQ != "" {
		if format == FormatTable && opts.Format != "" {
			return nil, errors.New("--jq cannot be combined with --output table")
		}
		query, err := gojq.Parse(opts.JQ)
		if err != nil {
			return nil, fmt.Errorf("invalid --jq expression: %w", err)
		}
		code, err := gojq.Compile(query)
		if err != nil {
			return nil, fmt.Errorf("invalid --jq expression: %w", err)
		}
		p.jq = code
		if format == FormatTable {
			p.format = FormatJSON
		}
	}
	return p, nil
}

// Format reports the effective format.
func (p *Printer) Format() Format { return p.format }

// IsMachine reports whether output is meant for programs.
func (p *Printer) IsMachine() bool { return p.format != FormatTable }

// Print writes value. In table format, table renders the human view; when table is nil the
// value is printed as indented JSON instead.
func (p *Printer) Print(value any, table func(*Table)) error {
	if p.jq != nil {
		return p.runJQ(value)
	}
	switch p.format {
	case FormatYAML:
		normalized, err := normalize(value)
		if err != nil {
			return err
		}
		enc := yaml.NewEncoder(p.out)
		enc.SetIndent(2)
		if err := enc.Encode(normalized); err != nil {
			return err
		}
		return enc.Close()
	case FormatTable:
		if table != nil {
			t := &Table{}
			table(t)
			return t.render(p.out)
		}
		fallthrough
	default:
		enc := json.NewEncoder(p.out)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(value)
	}
}

func (p *Printer) runJQ(value any) error {
	normalized, err := normalize(value)
	if err != nil {
		return err
	}
	iter := p.jq.Run(normalized)
	for {
		result, ok := iter.Next()
		if !ok {
			return nil
		}
		if err, isErr := result.(error); isErr {
			return fmt.Errorf("--jq: %w", err)
		}
		if s, isString := result.(string); isString {
			// Raw strings go to a terminal without control sequences; a pipe gets them as stored.
			if p.tty {
				s = Sanitize(s, true)
			}
			if _, err := fmt.Fprintln(p.out, s); err != nil {
				return err
			}
			continue
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(p.out, string(encoded)); err != nil {
			return err
		}
	}
}

// normalize converts typed values into plain maps and slices via JSON, so YAML and jq see
// exactly the same field names as JSON output.
func normalize(value any) (any, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var plain any
	if err := json.Unmarshal(encoded, &plain); err != nil {
		return nil, err
	}
	return plain, nil
}

// Table is a simple column-aligned text table.
type Table struct {
	headers []string
	rows    [][]string
	fields  [][2]string
}

// Header sets the column headers.
func (t *Table) Header(columns ...string) { t.headers = columns }

// Row appends one row.
func (t *Table) Row(cells ...string) { t.rows = append(t.rows, cells) }

// Field appends a "Name: value" line for single-object views.
func (t *Table) Field(name, value string) { t.fields = append(t.fields, [2]string{name, value}) }

func (t *Table) render(out io.Writer) error {
	fields := make([][]string, 0, len(t.fields))
	for _, field := range t.fields {
		fields = append(fields, []string{field[0] + ":", field[1]})
	}
	if err := writeAligned(out, fields); err != nil {
		return err
	}
	lines := t.rows
	if len(t.headers) > 0 {
		lines = append([][]string{t.headers}, t.rows...)
	}
	return writeAligned(out, lines)
}

// Sanitize makes text that others typed (names, labels, descriptions) safe to print on a
// terminal: control characters (C0, DEL, C1, so no escape sequence can move the cursor, recolour
// or rewrite what is on screen) and bidirectional overrides become U+FFFD. keepLines keeps
// newlines and tabs; a table cell gets spaces for them instead.
func Sanitize(s string, keepLines bool) string {
	clean := utf8.ValidString(s) // a stray 0x9b byte is CSI on 8-bit terminals; ranging makes it U+FFFD
	for _, r := range s {
		if unsafeRune(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r == '\n' || r == '\t') && keepLines:
			b.WriteRune(r)
		case r == '\n' || r == '\t' || r == '\r':
			b.WriteByte(' ')
		case unsafeRune(r):
			b.WriteRune('\uFFFD')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unsafeRune(r rune) bool {
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) ||
		(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c
}

// writeAligned pads cells to the widest cell of their column by display width, so CJK and
// other wide characters (two terminal columns each) line up; columns are two spaces apart.
func writeAligned(out io.Writer, lines [][]string) error {
	safe := make([][]string, len(lines))
	for i, cells := range lines {
		safe[i] = make([]string, len(cells))
		for j, cell := range cells {
			safe[i][j] = Sanitize(cell, false)
		}
	}
	lines = safe
	widths := []int{}
	for _, cells := range lines {
		for i, cell := range cells {
			if i >= len(widths) {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], runewidth.StringWidth(cell))
		}
	}
	var b strings.Builder
	for _, cells := range lines {
		b.Reset()
		for i, cell := range cells {
			b.WriteString(cell)
			if i < len(cells)-1 {
				b.WriteString(strings.Repeat(" ", widths[i]-runewidth.StringWidth(cell)+2))
			}
		}
		b.WriteByte('\n')
		if _, err := io.WriteString(out, b.String()); err != nil {
			return err
		}
	}
	return nil
}
