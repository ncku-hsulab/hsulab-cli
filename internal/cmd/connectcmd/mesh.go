//go:build connect2

package connectcmd

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/machinecmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/smbcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/sshcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

func meshCommand(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{Use: "connect"}
	cmd.Short = "Manage and reach machines over HsuLab Connect 2"
	cmd.Long = `Machines on the lab's private network, by name and port. Both computers need a running hsulabd.

  hsulab connect machine add --personal          trusted computer: login, Mesh and SSH
  hsulab connect machine add --code              enroll without leaving a new CLI login
  hsulab connect machine list                    list machines
  hsulab connect network                         inspect visible Mesh ACLs
  hsulab connect ssh status gpu1                 check local and destination login settings
  ssh alice@gpu1.hsulab.internal                 use the destination OS login
  hsulab connect machine personal gpu1 --account alice  preview owner SSH and Mesh together
  hsulab connect machine mesh gpu1               review who may connect to gpu1
  hsulab connect machine mesh gpu1 --sign        change it: a person confirms and signs
  hsulab connect service list                    list the services you can use
  hsulab connect open gpu1                       open one of them
  hsulab connect smb setup nas                   connect a machine's shared folders
  hsulab connect dial gpu1.hsulab.internal 5432  connect stdin and stdout to a TCP service
  hsulab connect ssh setup gpu1                  configure SSH for a permitted account

Three commands are about "services":
  hsulab connect service list            services you can use, with their addresses (read-only)
  hsulab connect machine service ...     what one machine publishes on the private network
  hsulab service 8080                    a public or lab-network URL for a port on this computer`
	service := &cobra.Command{Use: "service", Short: "List the services you can use", Long: `Read-only. To change what a machine publishes, use hsulab connect machine service; for a URL, use
hsulab service.`}
	service.AddCommand(newServiceListCmd(f))
	cmd.AddCommand(newNetworkCmd(f), machinecmd.NewConnectCmd(f), service, sshcmd.NewConnectCmd(f), newOpenCmd(f), smbcmd.NewCmd(f))
	cmd.AddCommand(&cobra.Command{
		Use:     "dial <host> <port>",
		Short:   "Connect stdin and stdout to a TCP port on a Connect machine",
		Long:    "Use a machine name or its .hsulab.internal name. The local daemon uses the signed Connect directory. SSH requires a Connect certificate and an authorized account.",
		Example: "  hsulab connect dial gpu1.hsulab.internal 5432",
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return meshDial(cmd.Context(), f, localapi.Endpoint, args[0], args[1])
		},
	})
	return cmd
}

func meshDial(ctx context.Context, f *cmdutil.Factory, endpoint, host, port string) error {
	host, ok := localapi.MeshHost(host)
	if !ok {
		return clierr.UsageError("%s", msg.T("mesh_host"))
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
		return clierr.UsageError("%s", msg.T("port_number"))
	}
	conn, reader, err := localapi.DialMesh(ctx, endpoint, host, uint16(n))
	if err != nil {
		if ctx.Err() != nil {
			return clierr.ErrCanceled
		}
		var p *localapi.Problem
		if errors.As(err, &p) {
			switch p.Code {
			case "mesh_owner_required":
				return &clierr.Error{Exit: clierr.ExitForbidden, Code: p.Code, Message: msg.T("mesh_owner_required")}
			case "mesh_unavailable":
				return &clierr.Error{Exit: clierr.ExitError, Code: p.Code, Message: msg.T(p.Code), Hint: msg.T("hint_mesh_unavailable")}
			case "not_found":
				return &clierr.Error{Exit: clierr.ExitError, Code: "mesh_unsupported", Message: msg.T("mesh_unsupported")}
			}
		}
		return daemonError(err)
	}
	return meshStdio(ctx, conn, reader, f.IOStreams.In, f.IOStreams.Out)
}

// stdout is the byte stream. A remote EOF ends the command even if stdin
// belongs to a parent process that is waiting for the proxy to exit.
func meshStdio(ctx context.Context, conn net.Conn, reader, stdin io.Reader, stdout io.Writer) error {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	go func() {
		if _, err := io.Copy(conn, stdin); err != nil {
			_ = conn.Close()
			return
		}
		if half, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
	}()
	_, err := io.Copy(stdout, reader)
	if ctx.Err() != nil {
		return clierr.ErrCanceled
	}
	if err != nil {
		return &clierr.Error{Exit: clierr.ExitError, Code: "mesh_disconnected", Message: msg.T("mesh_disconnected"), Err: err}
	}
	return nil
}
