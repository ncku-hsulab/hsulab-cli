package agentcmd

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
	"github.com/ncku-hsulab/hsulab-cli/skills"
)

// targets maps --target values to the user-level skills directory each agent loads, relative to
// the home directory.
var targets = map[string]string{
	"claude": filepath.Join(".claude", "skills"), // Claude Code
	"codex":  filepath.Join(".agents", "skills"), // Codex ($HOME/.agents/skills)
}

func newSkillCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "skill",
		Short: "Install the hsulab Agent Skill for coding agents",
	}
	cmd.AddCommand(newSkillInstallCmd(f))
	return cmd
}

func newSkillInstallCmd(f *cmdutil.Factory) *cobra.Command {
	var dir, target string
	var force bool
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Write the hsulab skill into an agent's skills directory",
		Long: `Write the hsulab skill (SKILL.md) into a skills directory, as <dir>/hsulab/, so coding
agents load it automatically. --target picks a user-level directory:
  claude  ~/.claude/skills (Claude Code, the default)
  codex   ~/.agents/skills (Codex)
--dir writes into any skills directory instead, such as a repository's .claude/skills.
A different existing file is kept unless --force is given; run this again after
` + "`hsulab update`" + ` to refresh the skill.`,
		Example: `  hsulab agent skill install
  hsulab agent skill install --target codex
  hsulab agent skill install --dir .claude/skills --force`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if dir != "" && cmd.Flags().Changed("target") {
				return clierr.UsageError("--dir and --target cannot be combined")
			}
			root, err := skillsDir(dir, target)
			if err != nil {
				return err
			}
			result, err := install(skills.Skill(), filepath.Join(root, skills.Name), force)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(result, func(t *output.Table) {
				t.Field("Skill", result.Dir)
				for _, file := range result.Files {
					t.Field(strings.ToUpper(file.Status[:1])+file.Status[1:], file.Path)
				}
			})
		},
	}
	cmd.Flags().StringVar(&dir, "dir", "", "skills directory to install into (the skill goes in <dir>/hsulab)")
	cmd.Flags().StringVar(&target, "target", "claude", "agent whose user-level skills directory to use: claude or codex")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite files that differ from this version's skill")
	_ = cmd.RegisterFlagCompletionFunc("target", cobra.FixedCompletions([]string{"claude", "codex"}, cobra.ShellCompDirectiveNoFileComp))
	return cmd
}

// skillsDir resolves the skills directory from --dir or --target.
func skillsDir(dir, target string) (string, error) {
	if dir != "" {
		return filepath.Abs(dir)
	}
	rel, ok := targets[target]
	if !ok {
		return "", clierr.UsageError("unknown --target %q (use claude or codex)", target)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", clierr.UsageError("cannot find the home directory (%v); pass --dir", err)
	}
	return filepath.Join(home, rel), nil
}

// installResult reports what install did.
type installResult struct {
	Skill string          `json:"skill"`
	Dir   string          `json:"dir"`
	Files []installedFile `json:"files"`
}

type installedFile struct {
	Path   string `json:"path"`
	Status string `json:"status"` // created, updated or unchanged
}

// install copies every file of src into dest. It checks all files before writing any, so a
// refusal leaves the directory as it was.
func install(src fs.FS, dest string, force bool) (*installResult, error) {
	type plan struct {
		target string
		data   []byte
		status string
	}
	var plans []plan
	var conflicts []string
	err := fs.WalkDir(src, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := fs.ReadFile(src, name)
		if err != nil {
			return err
		}
		target := filepath.Join(dest, filepath.FromSlash(name))
		existing, err := os.ReadFile(target)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			plans = append(plans, plan{target, data, "created"})
		case err != nil:
			return err
		case bytes.Equal(existing, data):
			plans = append(plans, plan{target, nil, "unchanged"})
		default:
			if !force {
				conflicts = append(conflicts, target)
			}
			plans = append(plans, plan{target, data, "updated"})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(conflicts) > 0 {
		return nil, &clierr.Error{
			Exit:    clierr.ExitConflict,
			Code:    "skill_exists",
			Message: "a different version of the skill is already installed: " + strings.Join(conflicts, ", "),
			Hint:    "pass --force to replace it with this version's skill",
			Details: map[string]any{"files": conflicts},
		}
	}
	result := &installResult{Skill: skills.Name, Dir: dest}
	for _, p := range plans {
		if p.data != nil {
			if err := os.MkdirAll(filepath.Dir(p.target), 0o755); err != nil { //nolint:gosec // skills are readable documentation
				return nil, err
			}
			if err := os.WriteFile(p.target, p.data, 0o644); err != nil { //nolint:gosec // skills are readable documentation
				return nil, err
			}
		}
		result.Files = append(result.Files, installedFile{Path: p.target, Status: p.status})
	}
	return result, nil
}
