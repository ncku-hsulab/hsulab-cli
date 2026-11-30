package cmdutil

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// lineReader reads answers one line at a time from the streams. It is kept per stream, so that
// consecutive questions do not lose input that a buffered reader has already taken.
var lineReaders = map[*iostreams.IOStreams]*bufio.Reader{}

func readLine(streams *iostreams.IOStreams) (string, error) {
	r, ok := lineReaders[streams]
	if !ok {
		r = bufio.NewReader(streams.In)
		lineReaders[streams] = r
	}
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if errors.Is(err, io.EOF) && line == "" {
		return "", clierr.ErrCanceled
	}
	return strings.TrimSpace(line), nil
}

// Prompt asks for one line of text on the terminal. Enter returns def. Without a terminal it returns
// def (or an error when there is no default), so scripts never block.
func Prompt(streams *iostreams.IOStreams, label, def string) (string, error) {
	if !streams.CanPrompt() {
		if def == "" {
			return "", clierr.UsageError("需要輸入 %s", label)
		}
		return def, nil
	}
	if def != "" {
		_, _ = fmt.Fprintf(streams.ErrOut, "%s (%s): ", label, def)
	} else {
		_, _ = fmt.Fprintf(streams.ErrOut, "%s: ", label)
	}
	answer, err := readLine(streams)
	if err != nil {
		return "", err
	}
	if answer == "" {
		return def, nil
	}
	return answer, nil
}

// Select asks the person to choose one of options by number. Enter picks the default (1-based index).
// It returns the zero-based index. Without a terminal it returns the default.
func Select(streams *iostreams.IOStreams, question string, options []string, def int) (int, error) {
	if !streams.CanPrompt() {
		return def, nil
	}
	for {
		_, _ = fmt.Fprintf(streams.ErrOut, "%s\n", question)
		for i, opt := range options {
			mark := " "
			if i == def {
				mark = "*"
			}
			_, _ = fmt.Fprintf(streams.ErrOut, "  %s %d) %s\n", mark, i+1, opt)
		}
		_, _ = fmt.Fprint(streams.ErrOut, "請輸入號碼 (Enter 選擇預設): ")
		answer, err := readLine(streams)
		if err != nil {
			return 0, err
		}
		if answer == "" {
			return def, nil
		}
		n, convErr := strconv.Atoi(answer)
		if convErr == nil && n >= 1 && n <= len(options) {
			return n - 1, nil
		}
		_, _ = fmt.Fprintf(streams.ErrOut, "請輸入 1 到 %d 之間的號碼。\n", len(options))
	}
}
