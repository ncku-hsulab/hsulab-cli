package cmdutil

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

func setTTY(t *testing.T) {
	t.Helper()
	t.Setenv("CI", "")
	t.Setenv("HSULAB_NO_TTY", "")
}

func TestSelectDefaultOnEnterAndReaskOnBadNumber(t *testing.T) {
	setTTY(t)
	s, feed := iostreams.NewFeeder()
	defer feed.End()
	done := make(chan struct{})
	var got int
	var err error
	go func() {
		got, err = Select(context.Background(), s, "要加入哪台？", []string{"這台電腦", "另一台"}, 0)
		close(done)
	}()
	if e := feed.Answer("請輸入號碼", "9"); e != nil {
		t.Fatal(e)
	}
	if e := feed.Answer("請輸入 1 到 2 之間的號碼", "2"); e != nil {
		t.Fatal(e)
	}
	<-done
	if err != nil || got != 1 {
		t.Fatalf("got %d, %v", got, err)
	}
}

func TestSelectEnterPicksTheDefault(t *testing.T) {
	setTTY(t)
	s, feed := iostreams.NewFeeder()
	defer feed.End()
	done := make(chan struct{})
	var got int
	var err error
	go func() {
		got, err = Select(context.Background(), s, "q", []string{"a", "b"}, 1)
		close(done)
	}()
	if e := feed.Answer("請輸入號碼", ""); e != nil {
		t.Fatal(e)
	}
	<-done
	if err != nil || got != 1 {
		t.Fatalf("Enter must pick the default: got %d, %v", got, err)
	}
}

func TestSelectWithoutATerminalTakesTheDefault(t *testing.T) {
	s, _ := iostreams.NewFeeder()
	s.SetTTY(false)
	if got, err := Select(context.Background(), s, "q", []string{"a", "b"}, 0); err != nil || got != 0 {
		t.Fatalf("got %d, %v", got, err)
	}
}

func TestPromptEnterReturnsTheDefault(t *testing.T) {
	setTTY(t)
	s, feed := iostreams.NewFeeder()
	defer feed.End()
	done := make(chan struct{})
	var got string
	var err error
	go func() {
		got, err = Prompt(context.Background(), s, "機器名稱", "gpu1")
		close(done)
	}()
	if e := feed.Answer("機器名稱 (gpu1)", ""); e != nil {
		t.Fatal(e)
	}
	<-done
	if err != nil || got != "gpu1" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// TestPromptStopsAtCtrlCWithoutWaitingForEnter: the read blocks (no line yet), and Ctrl-C (a canceled context) must
// return at once with the no-change message, not after Enter.
func TestPromptStopsAtCtrlCWithoutWaitingForEnter(t *testing.T) {
	setTTY(t)
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	s := &iostreams.IOStreams{In: pr, Out: &strings.Builder{}, ErrOut: &strings.Builder{}}
	s.SetTTY(true)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := Prompt(ctx, s, "機器名稱", "gpu1")
	if !errors.Is(err, ErrInterrupted) {
		t.Fatalf("got %v, want ErrInterrupted", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("the prompt waited for input after Ctrl-C")
	}
	if ErrInterrupted.Error() != "已取消，沒有變更" {
		t.Errorf("message %q", ErrInterrupted.Error())
	}
}

// TestStaleInputBeforeThePromptIsNotTheAnswer is the device-link bug: a line that arrived before the question (the
// earlier answer's newline, typed ahead) must not answer it. The answer is the one typed after the question.
func TestStaleInputBeforeThePromptIsNotTheAnswer(t *testing.T) {
	setTTY(t)
	s, feed := iostreams.NewFeeder()
	defer feed.End()
	StartInput(s)
	// The stale line arrives before the question is asked: it must be discarded, not read as "" (which means yes).
	if err := feed.Write(""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond) // the stale line is now queued
	done := make(chan struct{})
	var again bool
	var err error
	go func() {
		again, err = Ask(context.Background(), s, "要重新產生代碼嗎？", true)
		close(done)
	}()
	if e := feed.Answer("要重新產生代碼嗎？", "n"); e != nil {
		t.Fatal(e)
	}
	<-done
	if err != nil || again {
		t.Fatalf("the typed n must be the answer: again=%v err=%v", again, err)
	}
}
