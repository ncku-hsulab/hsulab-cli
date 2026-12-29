//go:build connect2

package connectcmd

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/connectview"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

func newNetworkCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use: "network", Short: "Show visible Mesh sources, destinations and allowed ports", Long: `Read-only Mesh ACL snapshot. JSON includes nodes, selectors and grants. Resolve grant.to against nodes and grant.selector against selectors. An SSH scope still needs an authorized account. Check hsulab connect ssh status <machine> before diagnosing a login. Use hsulab connect machine mesh <machine> to preview changes.`, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			api, err := connectapi.NewAuthorizedClient(f.HTTP(), connectapi.NewTokens(f.Portal))
			if err != nil {
				return err
			}
			network, err := connectview.ReadNetwork(cmd.Context(), api)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(network, func(t *output.Table) {
				nodes, sources := map[string]string{}, map[string]string{}
				for _, n := range network.Nodes {
					nodes[n.Id.String()] = n.Name
				}
				for _, s := range network.Selectors {
					sources[s.Id] = string(s.Type) + " " + s.Label
				}
				t.Header("SOURCE", "DESTINATION", "PORTS", "SSH SCOPE")
				for _, g := range network.Grants {
					ports := "status only"
					if word, err := g.Ports.AsMeshNetworkGrantsPorts0(); err == nil && word == connectapi.MeshNetworkGrantsPorts0All {
						ports = "TCP/UDP + ping"
					} else if spans, err := g.Ports.AsMeshNetworkGrantsPorts1(); err == nil {
						var values []string
						for _, r := range spans {
							v := fmt.Sprintf("%s:%d", r.Proto, r.From)
							if r.From != r.To {
								v += fmt.Sprintf("-%d", r.To)
							}
							values = append(values, v)
						}
						if len(values) > 0 {
							ports = strings.Join(values, ", ")
						}
					} else {
						ports = "unknown"
					}
					t.Row(sources[g.Selector], nodes[g.To.String()], ports, strconv.FormatBool(g.Ssh))
				}
			})
		},
	}
}
