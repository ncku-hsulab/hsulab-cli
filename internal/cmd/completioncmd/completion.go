// Package completioncmd implements `hsulab completion`: printing shell completion scripts and
// installing them for the current user with one marked, removable block in the shell's rc file.
package completioncmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// Shells are the shells `completion install` supports, in display order.
var Shells = []string{"zsh", "bash", "fish", "powershell"}

const (
	blockStart = "# >>> hsulab completion >>>"
	blockEnd   = "# <<< hsulab completion <<<"
)

// NewCmd returns `hsulab completion`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "completion",
		Short: "Set up shell completion (zsh, bash, fish, PowerShell)",
		Long: `Install, inspect or remove tab completion for hsulab.

` + "`hsulab completion install`" + ` writes the completion script to a directory hsulab owns
(` + "`${XDG_DATA_HOME:-~/.local/share}/hsulab/completions/<shell>`" + `; fish uses
` + "`~/.config/fish/completions/hsulab.fish`" + `, which needs no setup). The only change to your
shell configuration is one marked block in its rc file (` + "`~/.zshrc`, `~/.bashrc`" + ` or the
PowerShell profile) between "` + blockStart + `" and "` + blockEnd + `".
` + "`hsulab completion uninstall`" + ` removes the block and the files again; ` + "`hsulab update`" + `
refreshes the installed scripts.

` + "`hsulab completion <shell>`" + ` prints a script instead, for setups you manage yourself.`,
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newInstallCmd(f), newStatusCmd(f), newUninstallCmd(f), newRefreshCmd(f))
	for _, shell := range Shells {
		cmd.AddCommand(newPrintCmd(shell))
	}
	return cmd
}

func newPrintCmd(shell string) *cobra.Command {
	return &cobra.Command{
		Use:   shell,
		Short: "Print the " + shell + " completion script",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return generate(cmd.Root(), shell, cmd.OutOrStdout())
		},
	}
}

// generate writes the completion script for shell.
func generate(root *cobra.Command, shell string, w io.Writer) error {
	switch shell {
	case "zsh":
		return root.GenZshCompletion(w)
	case "bash":
		return root.GenBashCompletionV2(w, true)
	case "fish":
		return root.GenFishCompletion(w, true)
	case "powershell":
		return root.GenPowerShellCompletionWithDesc(w)
	}
	return clierr.UsageError("unknown shell %q (use %s)", shell, strings.Join(Shells, ", "))
}

// shellStatus is what is installed for one shell.
type shellStatus struct {
	Shell     string `json:"shell"`
	Installed bool   `json:"installed"`
	Script    string `json:"script"`
	// ScriptPresent reports whether the completion script file exists.
	ScriptPresent bool `json:"scriptPresent"`
	// RCFile is the file holding the marked block; empty for fish, which needs none.
	RCFile string `json:"rcFile,omitempty"`
	// BlockPresent reports whether RCFile contains the hsulab block.
	BlockPresent bool `json:"blockPresent"`
}

func statusOf(env *Env, shell string) (shellStatus, error) {
	paths, err := env.paths(shell)
	if err != nil {
		return shellStatus{}, err
	}
	s := shellStatus{Shell: shell, Script: paths.script, RCFile: paths.rc}
	s.ScriptPresent = fileExists(paths.script)
	if paths.rc != "" {
		data, err := os.ReadFile(paths.rc)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return s, err
		}
		s.BlockPresent = hasBlock(data)
	}
	s.Installed = s.ScriptPresent && (paths.rc == "" || s.BlockPresent)
	return s, nil
}

// Install writes the script and the rc block for shell. Running it again rewrites both.
func Install(env *Env, root *cobra.Command, shell string) (shellStatus, error) {
	paths, err := env.paths(shell)
	if err != nil {
		return shellStatus{}, err
	}
	var script bytes.Buffer
	if err := generate(root, shell, &script); err != nil {
		return shellStatus{}, err
	}
	if err := writeFile(paths.script, script.Bytes()); err != nil {
		return shellStatus{}, err
	}
	if paths.rc != "" {
		if err := setBlock(paths.rc, rcBlock(shell, paths.script)); err != nil {
			return shellStatus{}, err
		}
	}
	return statusOf(env, shell)
}

// Uninstall removes the rc block and the script for shell; nothing installed is not an error.
func Uninstall(env *Env, shell string) (shellStatus, error) {
	paths, err := env.paths(shell)
	if err != nil {
		return shellStatus{}, err
	}
	if paths.rc != "" {
		if err := setBlock(paths.rc, ""); err != nil {
			return shellStatus{}, err
		}
	}
	if err := os.Remove(paths.script); err != nil && !errors.Is(err, os.ErrNotExist) {
		return shellStatus{}, err
	}
	// The per-shell directory hsulab created; left alone when someone put other files there.
	if paths.ownDir {
		_ = os.Remove(filepath.Dir(paths.script))
		_ = os.Remove(filepath.Dir(filepath.Dir(paths.script)))
	}
	return statusOf(env, shell)
}

// Refresh rewrites the scripts of the shells that are installed and returns their names. `hsulab
// update` runs it with the new binary so completions match the new commands.
func Refresh(env *Env, root *cobra.Command) ([]string, error) {
	var refreshed []string
	for _, shell := range Shells {
		paths, err := env.paths(shell)
		if err != nil || !fileExists(paths.script) {
			continue
		}
		var script bytes.Buffer
		if err := generate(root, shell, &script); err != nil {
			return refreshed, err
		}
		if err := writeFile(paths.script, script.Bytes()); err != nil {
			return refreshed, err
		}
		refreshed = append(refreshed, shell)
	}
	return refreshed, nil
}

func newInstallCmd(f *cmdutil.Factory) *cobra.Command {
	var shell string
	var auto bool
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install completion for your shell",
		Long: `Install tab completion for the given shell (default: detected from $SHELL, or PowerShell
on Windows). Writes the script to a directory hsulab owns and adds one marked block to the
shell's rc file; running it again updates both. Open a new shell to use it.`,
		Example: `  hsulab completion install
  hsulab completion install --shell fish`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			env, err := CurrentEnv()
			if err != nil {
				return err
			}
			if shell == "" {
				shell = env.DetectShell()
				if shell == "" {
					if auto {
						return nil
					}
					return clierr.UsageError("could not tell your shell from $SHELL; pass --shell (%s)", strings.Join(Shells, ", "))
				}
			}
			status, err := Install(env, cmd.Root(), shell)
			if err != nil {
				return err
			}
			if auto {
				// One line for install scripts.
				where := status.Script
				if status.RCFile != "" {
					where = status.RCFile
				}
				cmdutil.Status(f.IOStreams, "Shell completion for %s set up in %s (undo: hsulab completion uninstall --shell %s).", shell, where, shell)
				return nil
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(status, func(t *output.Table) {
				t.Field("Shell", status.Shell)
				t.Field("Script", status.Script)
				if status.RCFile != "" {
					t.Field("Added to", status.RCFile)
				}
				t.Field("Next", "open a new shell; undo with `hsulab completion uninstall --shell "+shell+"`")
			})
		},
	}
	cmd.Flags().StringVar(&shell, "shell", "", "zsh, bash, fish or powershell (default: detected)")
	cmd.Flags().BoolVar(&auto, "auto", false, "for install scripts: do nothing when the shell is unknown, print one line")
	_ = cmd.Flags().MarkHidden("auto")
	_ = cmd.RegisterFlagCompletionFunc("shell", cobra.FixedCompletions(Shells, cobra.ShellCompDirectiveNoFileComp))
	return cmd
}

func newStatusCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show which shells have hsulab completion installed",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			env, err := CurrentEnv()
			if err != nil {
				return err
			}
			statuses := make([]shellStatus, 0, len(Shells))
			for _, shell := range Shells {
				s, err := statusOf(env, shell)
				if err != nil {
					return err
				}
				statuses = append(statuses, s)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			result := map[string]any{"detectedShell": env.DetectShell(), "shells": statuses}
			return printer.Print(result, func(t *output.Table) {
				t.Header("SHELL", "INSTALLED", "SCRIPT", "RC BLOCK")
				for _, s := range statuses {
					block := "not needed"
					if s.RCFile != "" {
						block = "missing in " + s.RCFile
						if s.BlockPresent {
							block = s.RCFile
						}
					}
					script := s.Script
					if !s.ScriptPresent {
						script = "—"
					}
					t.Row(s.Shell, yesNo(s.Installed), script, block)
				}
			})
		},
	}
}

func newUninstallCmd(f *cmdutil.Factory) *cobra.Command {
	var shell string
	var all bool
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove hsulab completion from your shell configuration",
		Long: `Remove the marked hsulab block from the shell's rc file and delete the completion script.
Defaults to the detected shell; --all removes it from every shell.`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			env, err := CurrentEnv()
			if err != nil {
				return err
			}
			shells := []string{shell}
			switch {
			case all && shell != "":
				return clierr.UsageError("use either --shell or --all")
			case all:
				shells = Shells
			case shell == "":
				if shells[0] = env.DetectShell(); shells[0] == "" {
					return clierr.UsageError("could not tell your shell from $SHELL; pass --shell or --all")
				}
			}
			removed := make([]shellStatus, 0, len(shells))
			for _, s := range shells {
				status, err := Uninstall(env, s)
				if err != nil {
					return err
				}
				removed = append(removed, status)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"shells": removed}, func(t *output.Table) {
				t.Header("SHELL", "REMOVED")
				for _, s := range removed {
					t.Row(s.Shell, yesNo(!s.ScriptPresent && !s.BlockPresent))
				}
			})
		},
	}
	cmd.Flags().StringVar(&shell, "shell", "", "zsh, bash, fish or powershell (default: detected)")
	cmd.Flags().BoolVar(&all, "all", false, "remove completion from every shell")
	_ = cmd.RegisterFlagCompletionFunc("shell", cobra.FixedCompletions(Shells, cobra.ShellCompDirectiveNoFileComp))
	return cmd
}

func newRefreshCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:    "refresh",
		Short:  "Rewrite the installed completion scripts (run by hsulab update)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			env, err := CurrentEnv()
			if err != nil {
				return err
			}
			refreshed, err := Refresh(env, cmd.Root())
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"refreshed": refreshed}, func(t *output.Table) {
				t.Field("Refreshed", strings.Join(refreshed, ", "))
			})
		},
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// ── paths and the rc block ──

// Env locates the user's directories. Tests build one over a temporary home.
type Env struct {
	GOOS      string
	Home      string
	Shell     string // $SHELL
	DataHome  string // $XDG_DATA_HOME, else ~/.local/share (Windows: %LOCALAPPDATA%)
	ConfigDir string // $XDG_CONFIG_HOME, else ~/.config
	ZDotDir   string // $ZDOTDIR, else Home
	// PowerShellProfile is the CurrentUserCurrentHost profile; asked from PowerShell (or
	// derived) when empty.
	PowerShellProfile string
	lookupProfile     func() string
}

// CurrentEnv reads the environment.
func CurrentEnv() (*Env, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	env := &Env{
		GOOS: runtime.GOOS, Home: home, Shell: os.Getenv("SHELL"),
		DataHome: os.Getenv("XDG_DATA_HOME"), ConfigDir: os.Getenv("XDG_CONFIG_HOME"), ZDotDir: os.Getenv("ZDOTDIR"),
	}
	if env.DataHome == "" {
		if env.GOOS == "windows" && os.Getenv("LOCALAPPDATA") != "" {
			env.DataHome = os.Getenv("LOCALAPPDATA")
		} else {
			env.DataHome = filepath.Join(home, ".local", "share")
		}
	}
	if env.ConfigDir == "" {
		env.ConfigDir = filepath.Join(home, ".config")
	}
	if env.ZDotDir == "" {
		env.ZDotDir = home
	}
	env.lookupProfile = lookupPowerShellProfile
	return env, nil
}

// lookupPowerShellProfile is replaced in tests.
var lookupPowerShellProfile = askPowerShellProfile

// askPowerShellProfile asks PowerShell for $PROFILE, which accounts for redirected Documents
// folders; "" when no PowerShell is installed.
func askPowerShellProfile() string {
	for _, name := range []string{"pwsh", "powershell"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := exec.CommandContext(ctx, path, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "$PROFILE").Output() //nolint:gosec // fixed command line
		cancel()
		if profile := strings.TrimSpace(string(out)); err == nil && filepath.IsAbs(profile) {
			return profile
		}
	}
	return ""
}

// DetectShell names the user's shell from $SHELL, PowerShell on Windows, or "" when unknown.
func (e *Env) DetectShell() string {
	name := strings.TrimSuffix(filepath.Base(e.Shell), ".exe")
	switch {
	case slices.Contains([]string{"zsh", "bash", "fish"}, name):
		return name
	case name == "pwsh" || name == "powershell":
		return "powershell"
	case e.GOOS == "windows":
		return "powershell"
	}
	return ""
}

type shellPaths struct {
	script string
	rc     string // empty: no rc change needed
	ownDir bool   // the script's directory is hsulab's own
}

func (e *Env) paths(shell string) (shellPaths, error) {
	own := filepath.Join(e.DataHome, "hsulab", "completions", shell)
	switch shell {
	case "zsh":
		return shellPaths{script: filepath.Join(own, "_hsulab"), rc: filepath.Join(e.ZDotDir, ".zshrc"), ownDir: true}, nil
	case "bash":
		rc := filepath.Join(e.Home, ".bashrc")
		// macOS Terminal starts login shells, which read ~/.bash_profile.
		if e.GOOS == "darwin" && fileExists(filepath.Join(e.Home, ".bash_profile")) {
			rc = filepath.Join(e.Home, ".bash_profile")
		}
		return shellPaths{script: filepath.Join(own, "hsulab.bash"), rc: rc, ownDir: true}, nil
	case "fish":
		return shellPaths{script: filepath.Join(e.ConfigDir, "fish", "completions", "hsulab.fish")}, nil
	case "powershell":
		if e.PowerShellProfile == "" && e.lookupProfile != nil {
			e.PowerShellProfile = e.lookupProfile()
		}
		profile := e.PowerShellProfile
		if profile == "" {
			if e.GOOS == "windows" {
				profile = filepath.Join(e.Home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1")
			} else {
				profile = filepath.Join(e.ConfigDir, "powershell", "Microsoft.PowerShell_profile.ps1")
			}
		}
		return shellPaths{script: filepath.Join(own, "hsulab.ps1"), rc: profile, ownDir: true}, nil
	}
	return shellPaths{}, clierr.UsageError("unknown shell %q (use %s)", shell, strings.Join(Shells, ", "))
}

// rcBlock is the marked block that loads the script.
func rcBlock(shell, script string) string {
	var body string
	switch shell {
	case "zsh":
		body = fmt.Sprintf(`fpath=(%s $fpath)
if (( $+functions[compdef] )); then
  autoload -Uz _hsulab && compdef _hsulab hsulab
else
  autoload -Uz compinit && compinit -i
fi`, shQuote(filepath.Dir(script)))
	case "bash":
		body = fmt.Sprintf(`[ -r %[1]s ] && . %[1]s`, shQuote(script))
	case "powershell":
		body = fmt.Sprintf(`if (Test-Path -LiteralPath %[1]s) { . %[1]s }`, psQuote(script))
	}
	return blockStart + "\n" + body + "\n" + blockEnd + "\n"
}

func hasBlock(data []byte) bool {
	return bytes.Contains(data, []byte(blockStart)) && bytes.Contains(data, []byte(blockEnd))
}

// setBlock replaces the marked block in rc with block ("" removes it), appending when absent.
// The rest of the file is kept byte for byte; a missing file is created only to add a block.
func setBlock(rc, block string) error {
	data, err := os.ReadFile(rc)
	if errors.Is(err, os.ErrNotExist) {
		if block == "" {
			return nil
		}
		data = nil
	} else if err != nil {
		return err
	}
	text := string(data)
	if start := strings.Index(text, blockStart); start >= 0 {
		if end := strings.Index(text[start:], blockEnd); end >= 0 {
			end += start + len(blockEnd)
			if end < len(text) && text[end] == '\n' {
				end++
			}
			before := text[:start]
			// Drop the blank line install added in front of the block.
			if block == "" && strings.HasSuffix(before, "\n\n") {
				before = before[:len(before)-1]
			}
			text = before + block + text[end:]
			return writeKeepingMode(rc, []byte(text))
		}
	}
	if block == "" {
		return nil
	}
	if text != "" {
		if !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		text += "\n"
	}
	return writeKeepingMode(rc, []byte(text+block))
}

// writeKeepingMode writes through symlinks (dotfile managers) and keeps the file's mode.
func writeKeepingMode(path string, data []byte) error {
	mode := os.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // shell config directories are normally world-readable
		return err
	}
	return os.WriteFile(path, data, mode) //nolint:gosec // the user's own rc file, a path built from $HOME
}

func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // completion scripts are not secret
		return err
	}
	return os.WriteFile(path, data, 0o644) //nolint:gosec // completion scripts are read by the shell
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
