// Package updatecmd implements `hsulab update`.
package updatecmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/build"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
	"github.com/ncku-hsulab/hsulab-cli/internal/update"
)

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
which HSULAB_NO_UPDATE_NOTIFIER=1 or ` + "`hsulab config set update_notifier false`" + ` turns off.`,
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
			if check || !plan.Available {
				return printer.Print(plan, func(t *output.Table) {
					t.Field("Installed", plan.Current)
					t.Field("Latest", plan.Latest)
					switch {
					case !build.IsRelease():
						t.Field("Note", "development build; install a release to use `hsulab update`")
					case plan.Available:
						t.Field("Update", "available — run `hsulab update`")
					default:
						t.Field("Update", "up to date")
					}
				})
			}
			if !build.IsRelease() {
				return clierr.UsageError("this is a development build (%s); install a release first", build.Version)
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, fmt.Sprintf("Update %s from %s to %s?", plan.Executable, plan.Current, plan.Latest)); err != nil {
				return err
			}
			cmdutil.Status(f.IOStreams, "Downloading and verifying %s…", plan.Latest)
			if err := update.Apply(cmd.Context(), f.HTTP(), plan); err != nil {
				return &clierr.Error{Exit: clierr.ExitError, Code: "update_failed", Message: "update failed: " + err.Error(), Err: err}
			}
			return printer.Print(map[string]any{"updated": true, "from": plan.Current, "to": plan.Latest, "executable": plan.Executable}, func(t *output.Table) {
				t.Field("Updated", plan.Current+" → "+plan.Latest)
			})
		},
	}
	cmd.Flags().BoolVar(&check, "check", false, "only report whether an update is available")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}
