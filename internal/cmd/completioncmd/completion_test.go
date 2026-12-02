package completioncmd

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

func testEnv(t *testing.T, goos, shell string) *Env {
	t.Helper()
	home := t.TempDir()
	return &Env{
		GOOS: goos, Home: home, Shell: shell, DataHome: filepath.Join(home, ".local", "share"),
		ConfigDir: filepath.Join(home, ".config"), ZDotDir: home,
		PowerShellProfile: filepath.Join(home, ".config", "powershell", "Microsoft.PowerShell_profile.ps1"),
	}
}

func testRoot() *cobra.Command {
	root := &cobra.Command{Use: "hsulab"}
	root.AddCommand(&cobra.Command{Use: "expose", Run: func(*cobra.Command, []string) {}})
	return root
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestZshInstallIsIdempotentAndUninstallRestoresTheRC(t *testing.T) {
	env := testEnv(t, "linux", "/bin/zsh")
	rc := filepath.Join(env.Home, ".zshrc")
	original := "export ZSH=~/.oh-my-zsh\nsource $ZSH/oh-my-zsh.sh\nalias ll='ls -l'"
	if err := os.WriteFile(rc, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		status, err := Install(env, testRoot(), "zsh")
		if err != nil {
			t.Fatal(err)
		}
		if !status.Installed || !status.BlockPresent || status.RCFile != rc {
			t.Fatalf("status: %+v", status)
		}
	}
	text := read(t, rc)
	if strings.Count(text, blockStart) != 1 || strings.Count(text, blockEnd) != 1 {
		t.Fatalf("exactly one block expected:\n%s", text)
	}
	if !strings.HasPrefix(text, original+"\n\n"+blockStart) {
		t.Fatalf("existing content must be kept and the block appended:\n%s", text)
	}
	dir := filepath.Join(env.DataHome, "hsulab", "completions", "zsh")
	for _, want := range []string{"fpath=('" + dir + "' $fpath)", "(( $+functions[compdef] ))", "autoload -Uz _hsulab && compdef _hsulab hsulab", "autoload -Uz compinit && compinit -i"} {
		if !strings.Contains(text, want) {
			t.Errorf("block lacks %q:\n%s", want, text)
		}
	}
	if script := read(t, filepath.Join(dir, "_hsulab")); !strings.HasPrefix(script, "#compdef hsulab") {
		t.Fatalf("zsh script: %.40s", script)
	}
	if info, _ := os.Stat(rc); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("rc mode changed to %v", info.Mode().Perm())
	}

	status, err := Uninstall(env, "zsh")
	if err != nil {
		t.Fatal(err)
	}
	if status.Installed || status.BlockPresent || status.ScriptPresent {
		t.Fatalf("after uninstall: %+v", status)
	}
	if got := read(t, rc); got != original+"\n" {
		t.Fatalf("uninstall must restore the rc file:\n%q\nwant %q", got, original+"\n")
	}
	if _, err := os.Stat(filepath.Join(env.DataHome, "hsulab", "completions")); !os.IsNotExist(err) {
		t.Error("the empty completions directory should go")
	}
	if _, err := Uninstall(env, "zsh"); err != nil {
		t.Fatalf("uninstalling twice is fine: %v", err)
	}
}

func TestOtherShells(t *testing.T) {
	env := testEnv(t, "darwin", "/opt/homebrew/bin/fish")
	if env.DetectShell() != "fish" {
		t.Fatalf("detect: %s", env.DetectShell())
	}
	status, err := Install(env, testRoot(), "fish")
	if err != nil {
		t.Fatal(err)
	}
	if status.RCFile != "" || status.Script != filepath.Join(env.ConfigDir, "fish", "completions", "hsulab.fish") || !status.Installed {
		t.Fatalf("fish needs no rc change: %+v", status)
	}

	// Bash on macOS edits ~/.bash_profile when it exists (login shells read it).
	if err := os.WriteFile(filepath.Join(env.Home, ".bash_profile"), []byte("# mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	status, err = Install(env, testRoot(), "bash")
	if err != nil {
		t.Fatal(err)
	}
	profile := read(t, filepath.Join(env.Home, ".bash_profile"))
	if status.RCFile != filepath.Join(env.Home, ".bash_profile") || !strings.Contains(profile, "[ -r '"+status.Script+"' ] && . '"+status.Script+"'") {
		t.Fatalf("bash: %+v\n%s", status, profile)
	}

	status, err = Install(env, testRoot(), "powershell")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, env.PowerShellProfile), "if (Test-Path -LiteralPath '"+status.Script+"') { . '"+status.Script+"' }") {
		t.Fatalf("PowerShell profile:\n%s", read(t, env.PowerShellProfile))
	}

	// Refresh rewrites only what is installed.
	if err := os.WriteFile(status.Script, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	refreshed, err := Refresh(env, testRoot())
	if err != nil || strings.Join(refreshed, ",") != "bash,fish,powershell" {
		t.Fatalf("refresh: %v %v", refreshed, err)
	}
	if read(t, status.Script) == "old" {
		t.Fatal("refresh must rewrite the script")
	}
	if _, err := os.Stat(filepath.Join(env.DataHome, "hsulab", "completions", "zsh", "_hsulab")); !os.IsNotExist(err) {
		t.Fatal("refresh must not install zsh")
	}
	if (&Env{GOOS: "linux"}).DetectShell() != "" || (&Env{GOOS: "windows"}).DetectShell() != "powershell" {
		t.Fatal("unknown shells are not guessed, except PowerShell on Windows")
	}
}

// The commands, in a temporary HOME: install for the detected shell, status, uninstall --all.
func TestCompletionCommands(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SHELL", "/bin/bash")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("ZDOTDIR", "")
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	saved := lookupPowerShellProfile
	lookupPowerShellProfile = func() string { return filepath.Join(home, "profile.ps1") }
	t.Cleanup(func() { lookupPowerShellProfile = saved })
	env := cmdtest.New(t, nil, nil)
	build := func(f *cmdutil.Factory) *cobra.Command {
		root := &cobra.Command{Use: "hsulab"}
		root.AddCommand(NewCmd(f))
		return root
	}
	if err := env.Run(build, "completion", "install"); err != nil {
		t.Fatal(err)
	}
	bashrc := read(t, filepath.Join(home, ".bashrc"))
	if !strings.Contains(bashrc, blockStart) {
		t.Fatalf(".bashrc:\n%s", bashrc)
	}
	if err := env.Run(build, "completion", "status"); err != nil {
		t.Fatal(err)
	}
	var status struct {
		Detected string        `json:"detectedShell"`
		Shells   []shellStatus `json:"shells"`
	}
	if err := json.Unmarshal(env.Out.Bytes(), &status); err != nil || status.Detected != "bash" || len(status.Shells) != 4 {
		t.Fatalf("status: %s", env.Out)
	}
	for _, s := range status.Shells {
		if s.Installed != (s.Shell == "bash") {
			t.Errorf("%s installed=%v", s.Shell, s.Installed)
		}
	}
	if err := env.Run(build, "completion", "uninstall", "--all"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(t, filepath.Join(home, ".bashrc")), blockStart) {
		t.Fatal("uninstall --all must remove the block")
	}
	if _, err := os.Stat(filepath.Join(home, ".zshrc")); !os.IsNotExist(err) {
		t.Fatal("uninstall must not create rc files")
	}
	// Install scripts: an unknown shell is skipped quietly.
	t.Setenv("SHELL", "")
	if err := env.Run(build, "completion", "install", "--auto"); err != nil {
		t.Fatalf("--auto with no known shell: %v", err)
	}
	// (Windows always has PowerShell.)
	if err := env.Run(build, "completion", "install"); runtime.GOOS != "windows" && (err == nil || err.Code != "usage") {
		t.Fatalf("without --auto an unknown shell is a usage error, got %v", err)
	}
}

// Windows' default execution policy would make the profile print an error in every new window:
// nothing is written, and the error says how to allow scripts.
func TestPowerShellRestrictedPolicyWritesNothing(t *testing.T) {
	defer i18n.Set(i18n.English)()
	for _, policy := range []string{"Restricted", "AllSigned"} {
		env := testEnv(t, "windows", "")
		env.PowerShellPolicy = policy
		root := &cobra.Command{Use: "hsulab"}
		_, err := Install(env, root, "powershell")
		var sb *ScriptsBlockedError
		if !errors.As(err, &sb) {
			t.Fatalf("%s: err = %v", policy, err)
		}
		if fileExists(env.PowerShellProfile) {
			t.Fatalf("%s: profile written", policy)
		}
		e := clierr.AsError(installError(err))
		if e.Code != "powershell_scripts_blocked" || !strings.Contains(e.Hint, "Set-ExecutionPolicy -Scope CurrentUser RemoteSigned") {
			t.Fatalf("%s: %+v", policy, e)
		}
	}
	env := testEnv(t, "windows", "")
	env.PowerShellPolicy = "RemoteSigned"
	if _, err := Install(env, &cobra.Command{Use: "hsulab"}, "powershell"); err != nil {
		t.Fatalf("RemoteSigned: %v", err)
	}
}

func TestBlockedProfileWriteNamesTheLine(t *testing.T) {
	defer i18n.Set(i18n.English)()
	env := &Env{GOOS: "windows"}
	err := installError(env.blocked(fs.ErrPermission, `C:\Users\a\Documents\PowerShell\profile.ps1`, ". 'x.ps1'"))
	e := clierr.AsError(err)
	if e.Code != "completion_not_writable" || !strings.Contains(e.Hint, "Controlled folder access") || !strings.Contains(e.Hint, ". 'x.ps1'") {
		t.Fatalf("%+v", e)
	}
	if env.blocked(errors.New("disk full"), "p", "l").Error() != "disk full" {
		t.Fatal("other errors must pass through")
	}
}
