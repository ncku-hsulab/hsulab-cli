package agentcmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/skills"
)

func newEnv(t *testing.T) *cmdtest.Env {
	t.Helper()
	env := cmdtest.New(t, http.NotFoundHandler(), nil)
	env.Factory.Output.Format = "" // raw text unless a test asks for machine output
	return env
}

func repoSkill(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "skills", "hsulab", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestEmbeddedSkillMatchesRepository(t *testing.T) {
	if !bytes.Equal(skills.Document(), repoSkill(t)) {
		t.Fatal("embedded SKILL.md differs from skills/hsulab/SKILL.md")
	}
	if !bytes.HasPrefix(skills.Document(), []byte("---\nname: hsulab\ndescription: ")) &&
		!bytes.HasPrefix(skills.Document(), []byte("---\r\nname: hsulab\r\ndescription: ")) {
		t.Fatal("SKILL.md must start with front matter naming the hsulab skill")
	}
}

func TestGuidePrintsBody(t *testing.T) {
	env := newEnv(t)
	if err := env.Run(NewCmd, "guide"); err != nil {
		t.Fatal(err)
	}
	out := env.Out.String()
	if !strings.HasPrefix(out, "# hsulab CLI") || strings.Contains(out, "name: hsulab") {
		t.Fatalf("guide should print the body without front matter, got %.80q", out)
	}
	if !strings.Contains(out, "hsulab auth status") {
		t.Fatal("guide lacks the sign-in check")
	}

	if err := env.Run(NewCmd, "guide", "--front-matter"); err != nil {
		t.Fatal(err)
	}
	if env.Out.String() != string(skills.Document()) {
		t.Fatal("--front-matter should print SKILL.md unchanged")
	}
}

func TestGuideJSON(t *testing.T) {
	env := newEnv(t)
	env.Factory.Output.Format = "json"
	if err := env.Run(NewCmd, "guide"); err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(env.Out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["guide"] != string(skills.Body()) {
		t.Fatal("JSON guide differs from the skill body")
	}
}

func TestPrompt(t *testing.T) {
	env := newEnv(t)
	if err := env.Run(NewCmd, "prompt"); err != nil {
		t.Fatal(err)
	}
	out := env.Out.String()
	for _, want := range []string{
		"You can work on the HsuLab lab website and Portal through the `hsulab` CLI.\n\n1. Run `hsulab version`.",
		"curl -fsSL https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.sh | sh\n",
		"irm https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.ps1 | iex\n",
		"2. Run `hsulab agent guide` and follow it. The same guide is at https://github.com/ncku-hsulab/hsulab-cli/blob/main/skills/hsulab/SKILL.md\n",
		"Never ask for or handle my passwords, codes or tokens.\n",
		"show me exactly what will change and wait for my OK.\n\nMy task:\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("prompt lacks %q", want)
		}
	}
	if out != Prompt || !strings.HasSuffix(out, "My task:\n") {
		t.Fatalf("unexpected prompt:\n%s", out)
	}
}

func TestSkillInstall(t *testing.T) {
	env := newEnv(t)
	env.Factory.Output.Format = "json"
	dir := t.TempDir()
	skillFile := filepath.Join(dir, "hsulab", "SKILL.md")

	if err := env.Run(NewCmd, "skill", "install", "--dir", dir); err != nil {
		t.Fatal(err)
	}
	assertInstalled(t, skillFile)
	assertStatus(t, env, "created")

	if err := env.Run(NewCmd, "skill", "install", "--dir", dir); err != nil {
		t.Fatalf("reinstalling the same version: %v", err)
	}
	assertStatus(t, env, "unchanged")

	if err := os.WriteFile(skillFile, []byte("edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := env.Run(NewCmd, "skill", "install", "--dir", dir)
	if err == nil || err.Exit != clierr.ExitConflict || err.Code != "skill_exists" {
		t.Fatalf("want skill_exists conflict, got %v", err)
	}
	if data, _ := os.ReadFile(skillFile); string(data) != "edited\n" {
		t.Fatal("a refused install must not change the file")
	}

	if err := env.Run(NewCmd, "skill", "install", "--dir", dir, "--force"); err != nil {
		t.Fatal(err)
	}
	assertInstalled(t, skillFile)
	assertStatus(t, env, "updated")
}

func TestSkillInstallTargets(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	env := newEnv(t)
	env.Factory.Output.Format = "json"

	if err := env.Run(NewCmd, "skill", "install"); err != nil {
		t.Fatal(err)
	}
	assertInstalled(t, filepath.Join(home, ".claude", "skills", "hsulab", "SKILL.md"))
	if err := env.Run(NewCmd, "skill", "install", "--target", "codex"); err != nil {
		t.Fatal(err)
	}
	assertInstalled(t, filepath.Join(home, ".agents", "skills", "hsulab", "SKILL.md"))

	if err := env.Run(NewCmd, "skill", "install", "--target", "vim"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("unknown target: want usage error, got %v", err)
	}
	if err := env.Run(NewCmd, "skill", "install", "--target", "codex", "--dir", home); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("--dir with --target: want usage error, got %v", err)
	}
}

func assertInstalled(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, skills.Document()) {
		t.Fatalf("%s does not contain this version's skill", path)
	}
}

func assertStatus(t *testing.T, env *cmdtest.Env, want string) {
	t.Helper()
	var result installResult
	if err := json.Unmarshal(env.Out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Files) == 0 {
		t.Fatal("no files reported")
	}
	for _, file := range result.Files {
		if file.Status != want {
			t.Fatalf("%s: status %s, want %s", file.Path, file.Status, want)
		}
	}
}

// hsulab update rewrites the copies the CLI wrote and nobody edited, and only reports the others.
func TestRefreshSkills(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	env := newEnv(t)
	old := []byte("an earlier version\n")
	place := func(dir string, written, now []byte) string {
		path := filepath.Join(home, dir, "hsulab", "SKILL.md")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, now, 0o600); err != nil {
			t.Fatal(err)
		}
		if written != nil {
			installed, err := loadInstalled()
			if err != nil {
				t.Fatal(err)
			}
			installed[path] = hash(written)
			if err := saveInstalled(installed); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	untouched := place("project/.claude/skills", old, old)
	edited := place(".claude/skills", old, []byte("my notes\n"))
	unknown := place(".agents/skills", nil, old)
	pulled := place("pulled/.claude/skills", old, skills.Document())
	gone := place("gone", old, old)
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}

	result, err := RefreshSkills()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(result.Refreshed, []string{untouched}) || !slices.Equal(result.Outdated, []string{unknown, edited}) {
		t.Fatalf("%+v", result)
	}
	assertInstalled(t, untouched)
	for path, want := range map[string]string{edited: "my notes\n", unknown: string(old)} {
		if data, _ := os.ReadFile(path); string(data) != want {
			t.Errorf("%s was changed", path)
		}
	}
	installed, _ := loadInstalled()
	if installed[gone] != "" {
		t.Error("a deleted copy must be forgotten")
	}
	// A pull brought this version's text: the next version must still know the file as its own.
	if installed[pulled] != hash(skills.Document()) {
		t.Error("a current copy must be recorded as this version's")
	}
	if again, err := RefreshSkills(); err != nil || len(again.Refreshed) != 0 {
		t.Fatalf("a second run: %+v %v", again, err)
	}
	// install records what it writes, so the next version may refresh it.
	if err := env.Run(NewCmd, "skill", "install", "--force"); err != nil {
		t.Fatal(err)
	}
	if installed, _ := loadInstalled(); installed[edited] != hash(skills.Document()) {
		t.Error("install must record the file")
	}
}
