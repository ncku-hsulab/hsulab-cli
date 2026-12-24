package connectcmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/connectview"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
	"github.com/ncku-hsulab/hsulab-cli/internal/names"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// computerNetwork is this computer's network; tests replace it.
var computerNetwork = connectview.SystemNetwork

func newServiceListCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "list [machine]",
		Short: "List the services you can use",
		Long: `Lists every service you can use on your own machines and on machines shared with you, including shared
ports nobody named. JSON also has the Connect IP, the protocol, the port and what opens each one.`,
		Example: `  hsulab connect service list
  hsulab connect service list gpu1
  hsulab connect service list --jq '.[] | select(.type == "web") | .open'`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			only := ""
			if len(args) == 1 {
				only = machineRef(args[0])
				if !names.ValidLabel(only) {
					return clierr.UsageError("%s", msg.T("bad_machine_name"))
				}
			}
			return listServices(cmd, f, only)
		},
	}
}

// listServices prints the services. Notes go to stderr: stdout is always the list.
func listServices(cmd *cobra.Command, f *cmdutil.Factory, only string) error {
	view, err := connectview.Read(cmd.Context(), f, only)
	if err != nil {
		return err
	}
	rows := []connectview.Service{}
	for _, m := range view.Machines {
		if only == "" || m.Name == only || m.ID == only {
			rows = append(rows, m.Services()...)
		}
	}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	if err := printer.Print(rows, func(t *output.Table) {
		t.Header(msg.T("h_machine"), msg.T("h_type"), msg.T("h_name"), msg.T("h_address"), msg.T("h_state"))
		for _, r := range rows {
			t.Row(r.Machine, typeLabel(r.Type), serviceLabel(r), r.Address, onlineLabel(r.Online))
		}
	}); err != nil {
		return err
	}
	if len(rows) == 0 && f.IOStreams.IsStderrTTY() {
		fmt.Fprintln(f.IOStreams.ErrOut, msg.T("no_services_hint"))
	}
	if len(rows) > 0 && !computerNetwork().Computer(cmd.Context()).Joined {
		cmdutil.Status(f.IOStreams, "%s", msg.T("not_joined_note"))
	}
	return nil
}

func typeLabel(key string) string {
	t, _ := connectview.TypeByKey(key)
	return t.Label.In(i18n.Current())
}

func serviceLabel(s connectview.Service) string {
	if s.Ports == "all" {
		return msg.T("all_ports")
	}
	return s.Name
}

func onlineLabel(online bool) string {
	if online {
		return msg.T("online")
	}
	return msg.T("offline")
}
