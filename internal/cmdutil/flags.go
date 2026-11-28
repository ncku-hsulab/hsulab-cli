package cmdutil

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// Confirm asks a yes/no question on the terminal. Without a terminal it refuses unless yes is
// already set, so unattended runs never block and never act without explicit consent.
func Confirm(streams *iostreams.IOStreams, yes bool, question string) error {
	if yes {
		return nil
	}
	if !streams.CanPrompt() {
		return clierr.UsageError("refusing to continue without confirmation: pass --yes to confirm (%s)", question)
	}
	_, _ = fmt.Fprintf(streams.ErrOut, "%s [y/N] ", question)
	answer, err := bufio.NewReader(streams.In).ReadString('\n')
	if err != nil && err != io.EOF {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return nil
	}
	return clierr.ErrCanceled
}

// ReadInput reads a value given as a literal, "@path" (file) or "-" (stdin).
func ReadInput(streams *iostreams.IOStreams, value string) ([]byte, error) {
	switch {
	case value == "-":
		return io.ReadAll(io.LimitReader(streams.In, 32<<20))
	case strings.HasPrefix(value, "@"):
		data, err := os.ReadFile(value[1:])
		if err != nil {
			return nil, clierr.UsageError("read %s: %v", value[1:], err)
		}
		return data, nil
	}
	return []byte(value), nil
}

// Status prints a progress line to stderr for people; machine output stays clean on stdout.
func Status(streams *iostreams.IOStreams, format string, args ...any) {
	_, _ = fmt.Fprintf(streams.ErrOut, format+"\n", args...)
}
