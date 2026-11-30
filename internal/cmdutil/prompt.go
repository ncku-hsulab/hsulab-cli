package cmdutil

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// ErrInterrupted is returned when the person presses Ctrl-C at a prompt. Nothing has been changed then.
var ErrInterrupted = &clierr.Error{Exit: clierr.ExitCanceled, Code: "canceled", Message: "已取消，沒有變更"}

// readers keeps one buffered reader per stream, so that consecutive questions do not lose typed input.
var (
	readersMu sync.Mutex
	readers   = map[*iostreams.IOStreams]*bufio.Reader{}
)

// ReadAnswer reads one line from the streams. It returns ErrInterrupted as soon as ctx ends (Ctrl-C), without
// waiting for Enter: the read itself keeps running in the background and its result is dropped.
func ReadAnswer(ctx context.Context, streams *iostreams.IOStreams) (string, error) {
	readersMu.Lock()
	r, ok := readers[streams]
	if !ok {
		r = bufio.NewReader(streams.In)
		readers[streams] = r
	}
	readersMu.Unlock()
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		line, err := r.ReadString('\n')
		done <- result{line, err}
	}()
	select {
	case <-ctx.Done():
		return "", ErrInterrupted
	case res := <-done:
		if res.err != nil && !errors.Is(res.err, io.EOF) {
			return "", res.err
		}
		if errors.Is(res.err, io.EOF) && res.line == "" {
			return "", clierr.ErrCanceled
		}
		return strings.TrimSpace(res.line), nil
	}
}

// Prompt asks for one line of text on the terminal. Enter returns def. Without a terminal it returns def (or an
// error when there is no default), so scripts never block.
func Prompt(ctx context.Context, streams *iostreams.IOStreams, label, def string) (string, error) {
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
	answer, err := ReadAnswer(ctx, streams)
	if err != nil {
		return "", err
	}
	if answer == "" {
		return def, nil
	}
	return answer, nil
}

// Select asks the person to choose one of options by number. Enter picks the default (0-based index). Without a
// terminal it returns the default.
func Select(ctx context.Context, streams *iostreams.IOStreams, question string, options []string, def int) (int, error) {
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
		answer, err := ReadAnswer(ctx, streams)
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

// Ask asks a yes/no question. Enter returns def. Without a terminal it returns def.
func Ask(ctx context.Context, streams *iostreams.IOStreams, question string, def bool) (bool, error) {
	if !streams.CanPrompt() {
		return def, nil
	}
	hint := "(y/N)"
	if def {
		hint = "(Y/n)"
	}
	for {
		_, _ = fmt.Fprintf(streams.ErrOut, "%s %s ", question, hint)
		answer, err := ReadAnswer(ctx, streams)
		if err != nil {
			return false, err
		}
		switch strings.ToLower(answer) {
		case "":
			return def, nil
		case "y", "yes", "是":
			return true, nil
		case "n", "no", "否":
			return false, nil
		}
		_, _ = fmt.Fprintln(streams.ErrOut, "請輸入 y 或 n。")
	}
}

// ConfirmCtx is Confirm, and it stops at Ctrl-C.
func ConfirmCtx(ctx context.Context, streams *iostreams.IOStreams, yes bool, question string) error {
	if yes {
		return nil
	}
	if !streams.CanPrompt() {
		return clierr.UsageError("refusing to continue without confirmation: pass --yes to confirm (%s)", question)
	}
	_, _ = fmt.Fprintf(streams.ErrOut, "%s [y/N] ", question)
	answer, err := ReadAnswer(ctx, streams)
	if err != nil {
		return err
	}
	switch strings.ToLower(answer) {
	case "y", "yes":
		return nil
	}
	return clierr.ErrCanceled
}
