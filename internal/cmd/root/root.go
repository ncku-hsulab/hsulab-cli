// Package root assembles the command tree. It wires dependencies and global flags only; each
// feature package owns its commands.
package root

import (
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/build"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/agentcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/apicmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/application"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/approvecmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/authcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/automationcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/completioncmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/configcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/connectcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/daemoncmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/devicecmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/route"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/site"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/tokencmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/updatecmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/user"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/versioncmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// New returns the root `hsulab` command.
func New(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hsulab",
		Short: "Work with HsuLab Portal, Connect machines and website from the command line",
		Long: `hsulab manages HsuLab Portal resources (app routes, SSO applications, accounts),
HsuLab Connect machines and website content, through the same APIs and permissions as
the web interface.

Output is a table on a terminal and JSON otherwise; use --output and --jq to choose.
Exit codes: 0 ok, 1 error, 2 usage, 3 not signed in, 4 forbidden, 5 conflict,
6 invalid input, 7 not found, 8 rate limited, 130 canceled.

Start here (no skill required):
  hsulab connect machine list       find your machines
  hsulab connect network            inspect private network rules
  hsulab connect ssh status gpu1    check the destination login and local daemon
  ssh alice@gpu1.hsulab.internal    use a permitted OS login
  hsulab service --help             publish a port through the gateway with access controls
  hsulab connect --help             join a computer or share a private service

Coding agents: read ` + "`hsulab agent guide`" + ` first.`,
		Version:       build.Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.SetVersionTemplate("hsulab {{.Version}}\n")
	flags := cmd.PersistentFlags()
	flags.StringVarP(&f.Output.Format, "output", "o", "", "output format: table, json or yaml")
	flags.StringVar(&f.Output.JQ, "jq", "", "filter JSON output with a jq expression")
	_ = cmd.RegisterFlagCompletionFunc("output", cobra.FixedCompletions(output.Formats, cobra.ShellCompDirectiveNoFileComp))

	cmd.AddGroup(
		&cobra.Group{ID: "core", Title: "Portal commands:"},
		&cobra.Group{ID: "site", Title: "Website commands:"},
		&cobra.Group{ID: "tool", Title: "CLI commands:"},
	)
	add := func(group string, children ...*cobra.Command) {
		for _, child := range children {
			child.GroupID = group
			cmd.AddCommand(child)
		}
	}
	add("core", route.NewServiceCmd(f), route.NewCmd(f), application.NewCmd(f), user.NewCmd(f), user.NewRoleCmd(f), tokencmd.NewCmd(f), daemoncmd.NewCmd(f), connectcmd.NewCmd(f))
	add("site", site.NewCmd(f))
	add("tool", authcmd.NewCmd(f), automationcmd.NewCmd(f), approvecmd.NewCmd(f), devicecmd.NewCmdWithSession(f, authcmd.DeviceSession(f)), agentcmd.NewCmd(f), apicmd.NewCmd(f), configcmd.NewCmd(f), updatecmd.NewCmd(f), versioncmd.NewCmd(f), completioncmd.NewCmd(f))
	cmd.SetHelpCommandGroupID("tool")
	return cmd
}
