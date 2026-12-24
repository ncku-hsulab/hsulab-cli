// Package updatecmd implements `hsulab update`.
package updatecmd

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/build"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/agentcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
	"github.com/ncku-hsulab/hsulab-cli/internal/elevate"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
	"github.com/ncku-hsulab/hsulab-cli/internal/update"
)

// refreshCompletions has the new binary rewrite the completion scripts that are installed, so
// they match its commands. Nothing is installed that was not there before.
func refreshCompletions(ctx context.Context, executable string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// The binary this command just verified and installed.
	out, err := exec.CommandContext(ctx, executable, "completion", "refresh", "--output", "json").Output()
	if err != nil {
		return nil, err
	}
	var result struct {
		Refreshed []string `json:"refreshed"`
	}
	if err := json.Unmarshal(out, &result); err != nil {
		return nil, err
	}
	return result.Refreshed, nil
}

// refreshSkills has the new binary rewrite the agent skills the CLI installed and nobody edited.
func refreshSkills(ctx context.Context, executable string) (*agentcmd.Refreshed, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, executable, "agent", "skill", "refresh", "--output", "json").Output()
	if err != nil {
		return nil, err
	}
	result := &agentcmd.Refreshed{}
	return result, json.Unmarshal(out, result)
}

// saySkills reports copies of the agent skill that were left alone.
func saySkills(f *cmdutil.Factory, result *agentcmd.Refreshed, err error) {
	switch {
	case err != nil:
		cmdutil.Status(f.IOStreams, "%s", msg.T("skill_not_refreshed", err))
	case len(result.Outdated) > 0:
		cmdutil.Status(f.IOStreams, "%s", msg.T("skill_outdated", strings.Join(result.Outdated, ", ")))
	}
}

// applyError explains a failed installation. A directory the user cannot write to gets one line
// that says what to run instead of the operating system's access-denied text.
func applyError(err error, goos string) error {
	var nw *update.NotWritableError
	if errors.As(err, &nw) {
		hint := msg.T("hint_not_writable_unix", selfPath())
		if goos == "windows" {
			hint = msg.T("hint_not_writable_windows", installPS1)
		}
		return &clierr.Error{
			Exit: clierr.ExitError, Code: "update_not_writable",
			Message: msg.T("not_writable", nw.Dir), Hint: hint, Err: err,
		}
	}
	return &clierr.Error{Exit: clierr.ExitError, Code: "update_failed", Message: msg.T("update_failed", err), Err: err}
}

// NewCmd returns `hsulab update`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	var check, yes bool
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Install the latest release of the CLI",
		Long: `Download the latest release from GitHub and replace this binary.

The release's checksums are signed with Sigstore by this repository's release workflow;
the update is installed only if that signature and the archive checksum both verify.
Nothing is ever installed automatically: terminals show a notice at most once a day,
which HSULAB_NO_UPDATE_NOTIFIER=1 or ` + "`hsulab config set update_notifier false`" + ` turns off.
After an update, shell completion scripts installed with ` + "`hsulab completion install`" + ` and unedited
agent skills installed with ` + "`hsulab agent skill install`" + ` are rewritten by the new version.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			update.CleanupOld()
			plan, err := update.Check(cmd.Context(), f.HTTP(), build.Version)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			managed := service.InstalledBinary(runtime.GOOS)
			// This binary stays (hsulabd updates it, or it is current), so its own skill is the one to install.
			if !check && build.IsRelease() && (managed != "" || !plan.Available) {
				result, err := agentcmd.RefreshSkills()
				saySkills(f, result, err)
			}
			// hsulabd keeps one hsulab per machine and updates it itself. Installing a second copy here would put two
			// binaries on PATH that disagree about the version, so this command reports instead.
			if managed != "" {
				return printer.Print(map[string]any{"managedBy": managed, "current": plan.Current, "latest": plan.Latest, "available": plan.Available, "updated": false}, func(t *output.Table) {
					t.Field(msg.T("label_installed"), plan.Current)
					t.Field(msg.T("label_latest"), plan.Latest)
					t.Field(msg.T("label_note"), msg.T("managed_notice", managed))
				})
			}
			if check || !plan.Available {
				return printer.Print(plan, func(t *output.Table) {
					t.Field(msg.T("label_installed"), plan.Current)
					t.Field(msg.T("label_latest"), plan.Latest)
					switch {
					case !build.IsRelease():
						t.Field(msg.T("label_note"), msg.T("dev_build_note"))
					case plan.Available:
						t.Field(msg.T("label_update"), msg.T("update_available"))
					default:
						t.Field(msg.T("label_update"), msg.T("up_to_date"))
					}
				})
			}
			if !build.IsRelease() {
				return clierr.UsageError("%s", msg.T("dev_build", build.Version))
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_update", plan.Executable, plan.Current, plan.Latest)); err != nil {
				return err
			}
			cmdutil.Status(f.IOStreams, "%s", msg.T("downloading", plan.Latest))
			if err := update.Apply(cmd.Context(), f.HTTP(), plan); err != nil {
				return applyError(err, runtime.GOOS)
			}
			completions, err := refreshCompletions(cmd.Context(), plan.Executable)
			if err != nil {
				cmdutil.Status(f.IOStreams, "%s", msg.T("completion_not_refreshed", err))
			}
			result := map[string]any{"updated": true, "from": plan.Current, "to": plan.Latest, "executable": plan.Executable, "completions": completions}
			refreshed, err := refreshSkills(cmd.Context(), plan.Executable)
			saySkills(f, refreshed, err)
			if err == nil {
				result["skills"] = refreshed.Refreshed
			}
			return printer.Print(result, func(t *output.Table) {
				t.Field(msg.T("label_updated"), plan.Current+" → "+plan.Latest)
				if len(completions) > 0 {
					t.Field(msg.T("label_completion"), msg.T("completion_refreshed", strings.Join(completions, ", ")))
				}
			})
		},
	}
	cmd.Flags().BoolVar(&check, "check", false, "only report whether an update is available")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

// selfPath is this binary's absolute path for the sudo hint: `sudo hsulab` is "command not found" when sudo's
// secure_path does not include the folder hsulab is in.
func selfPath() string {
	if exe, err := elevate.Executable(); err == nil {
		return exe
	}
	return "hsulab"
}
