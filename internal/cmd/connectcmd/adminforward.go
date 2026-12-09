package connectcmd

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/sshcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/names"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// newServiceForwardCmd is `hsulab connect service forward <service>.<machine> --as-admin`: a Portal administrator
// reaches a service a machine publishes, when its owner lets administrators do so (PROTOCOL.md 12.28). It runs in
// the foreground with this computer's device key; nothing is mounted or remembered.
func newServiceForwardCmd(f *cmdutil.Factory) *cobra.Command {
	var (
		asAdmin   bool
		localPort int
	)
	cmd := &cobra.Command{
		Use:   "forward <service>.<machine> --as-admin [--port N]",
		Short: "Reach a published service as a Portal administrator, until Ctrl-C",
		Long: `Listens on 127.0.0.1 and carries each connection to the service as a Portal administrator. It
works when the machine's owner lets administrators reach its services (hsulab connect machine admins
forward <machine> on) and you are a current administrator; the machine checks both. It runs until
Ctrl-C and changes no mounts. Services shared with you are mounted with hsulab connect service mount.`,
		Example: `  hsulab connect service forward jupyter.gpu1 --as-admin
  hsulab connect service forward jupyter.gpu1 --as-admin --port 18888`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !asAdmin {
				return clierr.UsageError("%s", msg.T("forward_as_admin_only"))
			}
			svc, machine, ok := strings.Cut(args[0], ".")
			if !ok || svc == "" || machine == "" {
				return clierr.UsageError("%s", msg.T("service_form"))
			}
			if !names.ValidLabel(svc) || !names.ValidLabel(machine) {
				return clierr.UsageError("%s", msg.T("bad_service_names"))
			}
			if localPort < 0 || localPort > 65535 {
				return clierr.UsageError("%s", msg.T("port_range"))
			}
			tunnel, err := sshcmd.NewPortTunnel(f)
			if err != nil || !tunnel.HasDevice() {
				return &clierr.Error{Exit: clierr.ExitError, Code: "device_not_ready", Message: msg.T("forward_needs_device"), Hint: msg.T("no_device_fix"), Err: err}
			}
			return serveAdminForward(cmd.Context(), f, tunnel, machine, svc, localPort)
		},
	}
	cmd.Flags().BoolVar(&asAdmin, "as-admin", false, "reach the service as a Portal administrator")
	cmd.Flags().IntVar(&localPort, "port", 0, "listen on this local port (default: the service's port, else any free port)")
	return cmd
}

func serveAdminForward(ctx context.Context, f *cmdutil.Factory, tunnel sshcmd.PortTunnel, machine, svc string, localPort int) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	listen := func(port int) (net.Listener, error) {
		want := localPort
		if want == 0 {
			want = port
		}
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(want))
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
		if err != nil && localPort == 0 {
			// The service's own port is taken on this computer: any free port does.
			ln, err = (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		}
		if err != nil {
			return nil, &clierr.Error{Exit: clierr.ExitError, Code: "local_port_in_use", Message: msg.T("local_port_in_use", addr), Err: err}
		}
		at := ln.Addr().String()
		if err := printer.Print(map[string]any{"machine": machine, "service": svc, "port": port, "listen": at, "as": "admin"}, func(t *output.Table) {
			t.Field("listen", at)
			t.Field("to", fmt.Sprintf("%s.%s:%d", svc, machine, port))
			t.Field("as", msg.T("as_admin")+" (Ctrl-C)")
		}); err != nil {
			_ = ln.Close()
			return nil, err
		}
		return ln, nil
	}
	var once sync.Once
	return tunnel.ServeAdminService(ctx, machine, svc, listen, func(error) {
		once.Do(func() { cmdutil.Status(f.IOStreams, "%s", msg.T("admin_forward_refused", svc, machine)) })
	})
}
