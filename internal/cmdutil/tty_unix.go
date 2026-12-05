//go:build !windows

package cmdutil

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// terminalFD is the file descriptor of in when it is a terminal.
func terminalFD(in io.Reader) (int, bool) {
	f, ok := in.(*os.File)
	if !ok {
		return 0, false
	}
	fd := int(f.Fd())
	return fd, term.IsTerminal(fd)
}

// pollInterval is how often a waiting prompt checks for Ctrl-C.
const pollInterval = 100 // milliseconds

// readTerminalLine answers one prompt on a terminal, synchronously: it discards what was typed before the
// prompt, prints it, and reads exactly one line, one byte at a time, so nothing past the newline is consumed.
// It waits with poll, so Ctrl-C (ctx) ends it without Enter, and nothing keeps reading the terminal after it
// returns: a child started next (sudo asking for a password) gets every keystroke.
func readTerminalLine(ctx context.Context, fd int, printPrompt func()) (string, error) {
	flushTerminalInput(fd)
	if printPrompt != nil {
		printPrompt()
	}
	var line []byte
	b := make([]byte, 1)
	for {
		if ctx.Err() != nil {
			return "", ErrInterrupted
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}} //nolint:gosec // a file descriptor fits in int32
		n, err := unix.Poll(fds, pollInterval)
		if errors.Is(err, unix.EINTR) || (err == nil && n == 0) {
			continue
		}
		if err != nil {
			return "", err
		}
		r, err := unix.Read(fd, b)
		switch {
		case errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN):
			continue
		case err != nil:
			return "", err
		case r == 0: // end of input (Ctrl-D)
			if len(line) == 0 {
				return "", clierr.ErrCanceled
			}
			return strings.TrimSpace(string(line)), nil
		case b[0] == '\n':
			return strings.TrimSpace(string(line)), nil
		}
		line = append(line, b[0])
	}
}

// FlushTerminalInput discards input typed on the terminal that nobody asked for yet, so it does not reach the
// next reader (a prompt, or sudo's password prompt). It does nothing when in is not a terminal.
func FlushTerminalInput(in io.Reader) {
	if fd, ok := terminalFD(in); ok {
		flushTerminalInput(fd)
	}
}
