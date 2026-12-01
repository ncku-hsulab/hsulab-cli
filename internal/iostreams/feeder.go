package iostreams

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

// syncBuffer is a bytes.Buffer that is safe for the program writing while a test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

// Feeder answers a test program's prompts one at a time. Answer waits until the prompt is printed, then writes the
// line, so the program sees an answer only after it asked. This matches a person at a terminal, and it is the only
// way to test prompts now that input typed before a prompt is discarded.
type Feeder struct {
	w   *io.PipeWriter
	out *syncBuffer
	pos int
}

// NewFeeder returns streams whose input is fed by the Feeder. The streams report a terminal; callers set CI and
// HSULAB_NO_TTY as their tests need. Everything the program prints to stderr is in streams.ErrOut.
func NewFeeder() (*IOStreams, *Feeder) {
	pr, pw := io.Pipe()
	errOut := &syncBuffer{}
	s := &IOStreams{In: pr, Out: &bytes.Buffer{}, ErrOut: errOut}
	s.SetTTY(true)
	return s, &Feeder{w: pw, out: errOut}
}

// Answer waits (up to five seconds) until prompt has been printed since the last answer, then gives line.
func (f *Feeder) Answer(prompt, line string) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		if rest := f.out.String()[f.pos:]; strings.Contains(rest, prompt) {
			f.pos += len(rest)
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the prompt %q was never printed; output %q", prompt, f.out.String()[f.pos:])
		}
		time.Sleep(2 * time.Millisecond)
	}
	_, err := f.w.Write([]byte(line + "\n"))
	return err
}

// Write sends a line now, without waiting for a prompt: input typed ahead of a question.
func (f *Feeder) Write(line string) error {
	_, err := f.w.Write([]byte(line + "\n"))
	return err
}

// End closes the input: the next read sees the end of the stream.
func (f *Feeder) End() { _ = f.w.Close() }

// FeedStreams makes existing streams answerable: their input becomes a pipe that the returned Feeder writes, and
// their stderr is also copied into a buffer the Feeder can read while the program runs. Use it when a test runs
// the command in another goroutine.
func FeedStreams(s *IOStreams) *Feeder {
	pr, pw := io.Pipe()
	s.In = pr
	out := &syncBuffer{}
	s.ErrOut = &teeWriter{out: out, inner: s.ErrOut}
	return &Feeder{w: pw, out: out}
}

// teeWriter writes to the feeder's buffer and to the original stderr, under one lock.
type teeWriter struct {
	mu    sync.Mutex
	out   *syncBuffer
	inner io.Writer
}

func (t *teeWriter) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, _ = t.out.Write(p)
	return t.inner.Write(p)
}
