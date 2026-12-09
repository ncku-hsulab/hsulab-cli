package sshcmd

import (
	"strconv"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// NewDoctorCmd returns `doctor [machine]`, which `hsulab connect` mounts.
func NewDoctorCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "doctor [machine]",
		Short: "Find where a connection to the relay, a machine or its sshd stops (read-only)",
		Long: `Tests each relay transport on its own (QUIC on UDP 443, TLS on TCP 443, the WebSocket
wss://relay.hsulab.net/v1/ws and the WebSocket tunnel wss://connect.hsulab.net/v1/tunnel, which
works through proxies that inspect TLS) through DNS, the socket, TLS, the WebSocket upgrade and the relay's Hello,
and shows the time and result of each stage and what to do next. With a machine it then opens the
tunnel the way ssh does and waits for sshd's first line.

It only reads: it doesn't sign, change a policy, mount or the SSH config, get a certificate or log in,
and it never turns TLS or host-key checks off. A stage that didn't run is "skipped". The exit code is
0 when nothing failed.

Getting a certificate or seeing the machine in the Portal doesn't mean SSH works; this command shows
the stage that does.`,
		Example: `  hsulab connect doctor
  hsulab connect doctor gpu1
  hsulab connect doctor gpu1 -o json`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			machine, err := machineArg(args)
			if err != nil {
				return err
			}
			env, err := productionEnv(f)
			if err != nil {
				return err
			}
			rep := Doctor(cmd.Context(), env, machine)
			if err := printDoctor(f, rep); err != nil {
				return err
			}
			if !rep.OK() {
				return clierr.Silent(exitFor(rep.Result))
			}
			return nil
		},
	}
}

func printDoctor(f *cmdutil.Factory, rep DoctorReport) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(rep, func(t *output.Table) {
		t.Header(dmsg.T("col_stage"), dmsg.T("col_transport"), dmsg.T("col_result"), "MS", dmsg.T("col_next"))
		for _, s := range rep.Stages {
			mark := "✓"
			switch s.Code {
			case CodeOK:
			case CodeSkipped:
				mark = "-"
			default:
				mark = "✗"
			}
			hint := s.Hint
			if s.Code == CodeOK && s.Detail != "" {
				hint = s.Detail
			}
			t.Row(s.Stage, s.Transport, mark+" "+s.Code, strconv.FormatInt(s.ElapsedMS, 10), hint)
		}
		t.Field(dmsg.T("f_relay"), rep.Relay)
		if rep.Proxy != "" {
			t.Field(dmsg.T("f_proxy"), rep.Proxy)
		}
		if rep.Machine != "" {
			t.Field(dmsg.T("f_machine"), rep.Machine+" ("+rep.Route+")")
		}
		t.Field(dmsg.T("f_result"), rep.Result+": "+rep.Hint)
	})
}
