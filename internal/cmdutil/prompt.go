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
var ErrInterrupted = &clierr.Error{Exit: clierr.ExitCanceled, Code: "canceled", Message: msg.T("canceled_no_change")}

// inputQueue is the input of a stream that is not a terminal file (a test's pipe; a Windows console): a single
// pump goroutine reads lines into a queue, so that a read abandoned by Ctrl-C never takes the next prompt's
// answer. A Unix terminal never gets one: see readTerminalLine. eof is set (before the queue is closed) when the stream ends.
type inputQueue struct {
	lines chan string
	mu    sync.Mutex
	eof   error
}

var (
	queuesMu sync.Mutex
	queues   = map[*iostreams.IOStreams]*inputQueue{}
)

// queueFor returns the stream's input queue, starting its pump on first use.
func queueFor(streams *iostreams.IOStreams) *inputQueue {
	queuesMu.Lock()
	defer queuesMu.Unlock()
	if q, ok := queues[streams]; ok {
		return q
	}
	q := &inputQueue{lines: make(chan string, 64)}
	queues[streams] = q
	go q.pump(streams.In)
	return q
}

// StartInput starts reading the stream now, without asking anything. Input written to the stream after this is
// queued, so a test can model input typed ahead of a question.
func StartInput(streams *iostreams.IOStreams) { queueFor(streams) }

// pump reads lines until the stream ends.
func (q *inputQueue) pump(in io.Reader) {
	br := bufio.NewReader(in)
	for {
		line, err := br.ReadString('\n')
		if line != "" {
			q.lines <- line
		}
		if err != nil {
			q.mu.Lock()
			q.eof = err
			q.mu.Unlock()
			close(q.lines)
			return
		}
	}
}

// flush drops input that arrived before the prompt was asked (a stale line, typed ahead, or left by an earlier
// prompt), so that the next answer is one the person gives now.
func (q *inputQueue) flush() {
	for {
		select {
		case _, ok := <-q.lines:
			if !ok {
				return
			}
		default:
			return
		}
	}
}

// Answer reads the answer to a prompt. Input that arrived before the prompt is discarded first (a stale line, typed
// ahead, or left by an earlier prompt), and only then is the prompt printed, so the answer is one given now. It
// returns ErrInterrupted as soon as ctx ends (Ctrl-C), without waiting for Enter.
func Answer(ctx context.Context, streams *iostreams.IOStreams, printPrompt func()) (string, error) {
	// On a terminal each prompt reads its own line and stops reading when it returns, so a child started after it
	// (sudo asking for a password) gets the keyboard. A background reader there would steal its keystrokes.
	if fd, ok := terminalFD(streams.In); ok {
		return readTerminalLine(ctx, fd, printPrompt)
	}
	q := queueFor(streams)
	q.flush()
	if printPrompt != nil {
		printPrompt()
	}
	select {
	case <-ctx.Done():
		return "", ErrInterrupted
	case line, ok := <-q.lines:
		if !ok {
			q.mu.Lock()
			err := q.eof
			q.mu.Unlock()
			if err == nil || errors.Is(err, io.EOF) {
				return "", clierr.ErrCanceled
			}
			return "", err
		}
		return strings.TrimSpace(line), nil
	}
}

// Prompt asks for one line of text on the terminal. Enter returns def. Without a terminal it returns def (or an
// error when there is no default), so scripts never block.
func Prompt(ctx context.Context, streams *iostreams.IOStreams, label, def string) (string, error) {
	if !streams.CanPrompt() {
		if def == "" {
			return "", clierr.UsageError("%s", msg.T("input_required", label))
		}
		return def, nil
	}
	answer, err := Answer(ctx, streams, func() {
		if def != "" {
			_, _ = fmt.Fprintf(streams.ErrOut, "%s (%s): ", label, def)
		} else {
			_, _ = fmt.Fprintf(streams.ErrOut, "%s: ", label)
		}
	})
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
		answer, err := Answer(ctx, streams, func() {
			_, _ = fmt.Fprintf(streams.ErrOut, "%s\n", question)
			for i, opt := range options {
				mark := " "
				if i == def {
					mark = "*"
				}
				_, _ = fmt.Fprintf(streams.ErrOut, "  %s %d) %s\n", mark, i+1, opt)
			}
			_, _ = fmt.Fprint(streams.ErrOut, msg.T("select_prompt"))
		})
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
		_, _ = fmt.Fprintln(streams.ErrOut, msg.T("select_out_of_range", len(options)))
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
		answer, err := Answer(ctx, streams, func() {
			_, _ = fmt.Fprintf(streams.ErrOut, "%s %s ", question, hint)
		})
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
		_, _ = fmt.Fprintln(streams.ErrOut, msg.T("yes_or_no"))
	}
}

// NeedsYes is the refusal of a change that nobody can confirm here, because there is no terminal.
func NeedsYes(message string) error {
	return &clierr.Error{Exit: clierr.ExitUsage, Code: "usage", Message: message, Hint: msg.T("hint_needs_yes")}
}

// ConfirmCtx is Confirm, and it stops at Ctrl-C.
func ConfirmCtx(ctx context.Context, streams *iostreams.IOStreams, yes bool, question string) error {
	if yes {
		return nil
	}
	if !streams.CanPrompt() {
		return NeedsYes(msg.T("confirm_needs_yes", question))
	}
	answer, err := Answer(ctx, streams, func() {
		_, _ = fmt.Fprintf(streams.ErrOut, "%s [y/N] ", question)
	})
	if err != nil {
		return err
	}
	switch strings.ToLower(answer) {
	case "y", "yes", "是":
		return nil
	}
	return clierr.ErrCanceled
}
