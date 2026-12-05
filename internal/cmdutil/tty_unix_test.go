//go:build darwin || linux

package cmdutil

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// openPTY returns a pseudo-terminal: the master (the keyboard side) and the slave (what the CLI reads as stdin).
func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	m, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no pseudo-terminals here: %v", err)
	}
	name, err := ptySlaveName(m)
	if err != nil {
		_ = unix.Close(m)
		t.Skipf("pseudo-terminal setup: %v", err)
	}
	s, err := os.OpenFile(name, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		_ = unix.Close(m)
		t.Skipf("open %s: %v", name, err)
	}
	master = os.NewFile(uintptr(m), "ptmx")
	t.Cleanup(func() { _ = s.Close(); _ = master.Close() })
	return master, s
}

func ptyStreams(t *testing.T, slave *os.File) *iostreams.IOStreams {
	t.Helper()
	setTTY(t)
	s := &iostreams.IOStreams{In: slave, Out: &strings.Builder{}, ErrOut: &strings.Builder{}}
	s.SetTTY(true)
	if _, ok := terminalFD(s.In); !ok {
		t.Skip("the pty slave is not seen as a terminal")
	}
	return s
}

// typeLine types on the keyboard side.
func typeLine(t *testing.T, master *os.File, line string) {
	t.Helper()
	if _, err := master.Write([]byte(line + "\n")); err != nil {
		t.Fatal(err)
	}
}

// readLineDirectly reads one line from the terminal the way sudo does, with nothing of the CLI in between.
func readLineDirectly(t *testing.T, slave *os.File) string {
	t.Helper()
	got, err := readTerminalLine(context.Background(), int(slave.Fd()), nil)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// The bug: after the guided prompts, sudo asked for the password and the CLI's leftover reader took the
// keystrokes, so every password was wrong and Enter had to be pressed twice. After a prompt returns, the next
// line on the terminal must reach whoever reads it next, whole.
func TestTerminalPromptLeavesTheKeyboardToTheNextReader(t *testing.T) {
	master, slave := openPTY(t)
	s := ptyStreams(t, slave)
	before := runtime.NumGoroutine()

	answers := make(chan string, 2)
	go func() {
		n, _ := Prompt(context.Background(), s, "Number", "1")
		name, _ := Prompt(context.Background(), s, "Machine name", "gpu1")
		answers <- n
		answers <- name
	}()
	time.Sleep(50 * time.Millisecond)
	typeLine(t, master, "")
	time.Sleep(50 * time.Millisecond)
	typeLine(t, master, "")
	if n, name := <-answers, <-answers; n != "1" || name != "gpu1" {
		t.Fatalf("defaults: %q %q", n, name)
	}

	// sudo's turn: the password typed now goes to sudo, not to the CLI.
	done := make(chan string, 1)
	go func() { done <- readLineDirectly(t, slave) }()
	time.Sleep(50 * time.Millisecond)
	typeLine(t, master, "hunter2")
	select {
	case got := <-done:
		if got != "hunter2" {
			t.Fatalf("the next reader got %q, want the whole password", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the password never reached the next reader: something else is reading the terminal")
	}
	time.Sleep(pollInterval * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("a goroutine outlived the prompts: %d before, %d after", before, after)
	}
}

func TestTerminalPromptDiscardsWhatWasTypedBeforeIt(t *testing.T) {
	master, slave := openPTY(t)
	s := ptyStreams(t, slave)
	typeLine(t, master, "stale")
	time.Sleep(50 * time.Millisecond)
	got := make(chan string, 1)
	go func() {
		name, _ := Prompt(context.Background(), s, "Machine name", "gpu1")
		got <- name
	}()
	time.Sleep(50 * time.Millisecond)
	typeLine(t, master, "gpu2")
	if name := <-got; name != "gpu2" {
		t.Fatalf("got %q: input typed before the question answered it", name)
	}
}

func TestTerminalPromptStopsAtCtrlCAndReadsNothingMore(t *testing.T) {
	master, slave := openPTY(t)
	s := ptyStreams(t, slave)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	if _, err := Prompt(ctx, s, "Machine name", "gpu1"); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("got %v, want ErrInterrupted", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("Ctrl-C waited for Enter")
	}
	done := make(chan string, 1)
	go func() { done <- readLineDirectly(t, slave) }()
	time.Sleep(50 * time.Millisecond)
	typeLine(t, master, "after")
	select {
	case got := <-done:
		if got != "after" {
			t.Fatalf("got %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("an abandoned prompt is still reading the terminal")
	}
}

// FlushTerminalInput, called before sudo starts, drops a line typed ahead so it is not taken as the password.
func TestFlushBeforeSudoDropsTypedAheadInput(t *testing.T) {
	master, slave := openPTY(t)
	typeLine(t, master, "typed-ahead")
	time.Sleep(50 * time.Millisecond)
	FlushTerminalInput(slave)
	done := make(chan string, 1)
	go func() { done <- readLineDirectly(t, slave) }()
	time.Sleep(50 * time.Millisecond)
	typeLine(t, master, "password")
	if got := <-done; got != "password" {
		t.Fatalf("got %q", got)
	}
}
