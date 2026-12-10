package sshcmd

import (
	"strconv"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/auth"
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
works through proxies that inspect TLS). The WebSocket stages cover DNS, the socket or proxy CONNECT,
outer TLS, HTTP upgrade, inner TLS (ws-tunnel), and the relay's Hello. Each stage shows its elapsed
time and result. The WebSocket probes use the same per-attempt budget as the dial. With a machine it then opens the
tunnel the way ssh does and waits for sshd's first line.

The doctor leaves SSH config, SSH certificates and stored sign-in credentials untouched. Machine
checks use an already-cached Portal access token. TLS and host-key checks stay enabled. A stage that
didn't run is "skipped". The exit code is 0 on success.

JSON includes transports[].proxy (host and optional port, or "" for direct). When a WebSocket upgrade
receives a response, transports[].http_status is its HTTP status. The tls stage includes issuer_cn
when the peer certificate names an issuer.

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
			rep := Doctor(auth.WithoutRefresh(cmd.Context()), env, machine)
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
		for _, info := range rep.Transports {
			if info.Proxy != "" {
				t.Field(string(info.Transport)+" "+dmsg.T("f_proxy"), info.Proxy)
			}
			if info.HTTPStatus != 0 {
				t.Field(string(info.Transport)+" HTTP", strconv.Itoa(info.HTTPStatus))
			}
		}
		if rep.Machine != "" {
			t.Field(dmsg.T("f_machine"), rep.Machine+" ("+rep.Route+")")
		}
		t.Field(dmsg.T("f_result"), rep.Result+": "+rep.Hint)
	})
}
