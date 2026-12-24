package cmdutil

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// Confirm asks a yes/no question on the terminal. Without a terminal it refuses unless yes is
// already set, so unattended runs never block and never act without explicit consent.
func Confirm(streams *iostreams.IOStreams, yes bool, question string) error {
	return ConfirmCtx(context.Background(), streams, yes, question)
}

// ReadInput reads a value given as a literal, "@path" (file) or "-" (stdin).
func ReadInput(streams *iostreams.IOStreams, value string) ([]byte, error) {
	switch {
	case value == "-":
		return io.ReadAll(io.LimitReader(streams.In, 32<<20))
	case strings.HasPrefix(value, "@"):
		data, err := os.ReadFile(value[1:])
		if err != nil {
			return nil, clierr.UsageError("%s", msg.T("read_file", value[1:], err))
		}
		return data, nil
	}
	return []byte(value), nil
}

// MorePages says on stderr that a list stops at its first page; the output itself has no room for it.
func MorePages(streams *iostreams.IOStreams) {
	Status(streams, "%s", msg.T("more_pages"))
}

// Status prints a progress line to stderr for people; machine output stays clean on stdout.
// Control characters in what servers or other people wrote are not passed to the terminal.
func Status(streams *iostreams.IOStreams, format string, args ...any) {
	_, _ = fmt.Fprintln(streams.ErrOut, output.Sanitize(fmt.Sprintf(format, args...), true))
}
