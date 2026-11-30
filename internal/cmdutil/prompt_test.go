package cmdutil

import (
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

func TestSelectDefaultOnEnterAndReaskOnBadNumber(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("HSULAB_NO_TTY", "")
	s, in, _, errOut := iostreams.Test()
	s.SetTTY(true)
	in.WriteString("9\n2\n")
	got, err := Select(s, "要加入哪台？", []string{"這台電腦", "另一台"}, 0)
	if err != nil || got != 1 {
		t.Fatalf("got %d, %v", got, err)
	}
	if !strings.Contains(errOut.String(), "請輸入 1 到 2 之間的號碼") {
		t.Errorf("bad number needs a zh-Hant re-ask: %q", errOut.String())
	}

	s2, in2, _, _ := iostreams.Test()
	s2.SetTTY(true)
	in2.WriteString("\n")
	if got, err := Select(s2, "q", []string{"a", "b"}, 1); err != nil || got != 1 {
		t.Fatalf("Enter must pick the default: got %d, %v", got, err)
	}
}

func TestSelectWithoutATerminalTakesTheDefault(t *testing.T) {
	s, _, _, _ := iostreams.Test()
	if got, err := Select(s, "q", []string{"a", "b"}, 0); err != nil || got != 0 {
		t.Fatalf("got %d, %v", got, err)
	}
}

func TestPromptEnterReturnsTheDefault(t *testing.T) {
	s, in, _, _ := iostreams.Test()
	s.SetTTY(true)
	t.Setenv("CI", "")
	t.Setenv("HSULAB_NO_TTY", "")
	in.WriteString("\n")
	if got, err := Prompt(s, "機器名稱", "gpu1"); err != nil || got != "gpu1" {
		t.Fatalf("got %q, %v", got, err)
	}
}
