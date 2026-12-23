//go:build connect2

package machinecmd

import (
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

var ingressMsg = i18n.Register("machinecmd.mesh.ingress", i18n.Catalog{
	"ports":    {En: "Replace gateway ports. Repeat for each HTTP service port that allows external URLs. This creates no URL.", Zh: "取代閘道連接埠清單。每個允許使用對外網址的 HTTP 連接埠指定一次。網址需另外建立"},
	"add_port": {En: "Add one HTTP service port to the gateway ports and keep the others. Repeat for more.", Zh: "新增一個閘道連接埠並保留其他連接埠，可重複指定"},
	"accounts": {En: "Replace web terminal logins. Repeat for each SSH account already authorized on the machine. Connect verifies access on submission.", Zh: "取代網頁終端機帳號清單。每個已授權的 SSH 帳號指定一次，送出時由 Connect 核對權限"},
	"clear_gw": {En: "Remove gateway access to this machine. External URLs will stop working.", Zh: "移除閘道連線權限，這台機器的對外網址將無法使用"},
	"clear_wt": {En: "Remove all web terminal access to this machine. Other SSH access stays unchanged.", Zh: "移除這台機器的所有網頁終端機登入權限，保留其他 SSH 權限"},
	"port":     {En: "Specify each HTTP port once, only for services allowing external URLs. Port 22 is reserved. Use --clear-gateway to remove all ports.", Zh: "請指定允許使用對外網址的 HTTP 連接埠，不能重複或使用 22。要全部移除，請用 --clear-gateway。"},
	"account":  {En: "Specify each valid SSH account once. Use --clear-terminal to remove all web terminal accounts.", Zh: "請指定有效且不重複的 SSH 帳號。要全部移除，請用 --clear-terminal。"},
	"missing":  {En: "No grant for %s in this draft.", Zh: "草案中沒有「%s」的授權。"},
	"invalid":  {En: "Review the existing %s grant before replacing it. Remove expired grants first.", Zh: "請檢查「%s」現有授權。已到期的授權須先移除。"},
})

type meshIngressFlags struct {
	ports, addPorts, accounts   []string
	clearGateway, clearTerminal bool
}

func (f *meshIngressFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringArrayVar(&f.ports, "gateway-port", nil, ingressMsg.T("ports"))
	cmd.Flags().StringArrayVar(&f.addPorts, "add-gateway-port", nil, ingressMsg.T("add_port"))
	cmd.Flags().StringArrayVar(&f.accounts, "terminal-account", nil, ingressMsg.T("accounts"))
	cmd.Flags().BoolVar(&f.clearGateway, "clear-gateway", false, ingressMsg.T("clear_gw"))
	cmd.Flags().BoolVar(&f.clearTerminal, "clear-terminal", false, ingressMsg.T("clear_wt"))
	cmd.MarkFlagsMutuallyExclusive("gateway-port", "add-gateway-port", "clear-gateway")
	cmd.MarkFlagsMutuallyExclusive("terminal-account", "clear-terminal")
}

// Explicit inputs replace only the selected ingress. The server rechecks the
// live service and SSH mappings (including reductions) at upload time.
func (f meshIngressFlags) apply(doc *docs.Policy, m *connectapi.MachineDetail, now time.Time) error {
	if !f.clearGateway && !f.clearTerminal && len(f.ports)+len(f.addPorts)+len(f.accounts) == 0 {
		return nil
	}
	next := *doc
	next.Grants = slices.Clone(doc.Grants)
	if f.clearGateway || len(f.ports) > 0 {
		var ports []docs.Range
		for _, value := range f.ports {
			port, err := gatewayPort(m, value)
			if err != nil {
				return err
			}
			r := docs.Range{Proto: "TCP", From: port, To: port}
			if f.clearGateway || slices.Contains(ports, r) {
				return clierr.UsageError("%s", ingressMsg.T("port"))
			}
			ports = append(ports, r)
		}
		if err := replaceIngress(&next, "gateway", ports, nil, now); err != nil {
			return err
		}
	}
	for _, value := range f.addPorts {
		port, err := gatewayPort(m, value)
		if err != nil {
			return err
		}
		if _, err := addGatewayPort(&next, port, now); err != nil {
			return err
		}
	}
	if f.clearTerminal || len(f.accounts) > 0 {
		var ports []docs.Range
		for i, a := range f.accounts {
			if f.clearTerminal || !policy.ValidAccount(a) || slices.Contains(f.accounts[:i], a) {
				return clierr.UsageError("%s", ingressMsg.T("account"))
			}
		}
		if !f.clearTerminal {
			ports = []docs.Range{{Proto: "TCP", From: clientstream.SSHPort, To: clientstream.SSHPort}}
		}
		if err := replaceIngress(&next, "web-terminal", ports, slices.Clone(f.accounts), now); err != nil {
			return err
		}
	}
	doc.Grants = next.Grants
	return nil
}

// gatewayPort reads a port the gateway may be allowed to reach: one of the machine's public HTTP services.
func gatewayPort(m *connectapi.MachineDetail, value string) (uint16, error) {
	n, err := strconv.ParseUint(value, 10, 16)
	port := uint16(n) // #nosec G115 -- parsed as 16 bits.
	if err != nil || n == 0 || n == clientstream.SSHPort || strconv.FormatUint(n, 10) != value ||
		!slices.ContainsFunc(m.Services, func(s connectapi.ServiceView) bool { return s.Port == int(port) && publicHTTP(m, s) }) {
		return 0, clierr.UsageError("%s", ingressMsg.T("port"))
	}
	return port, nil
}

// Preserve the original ID and lifetime on replacement, even when narrowing.
func replaceIngress(doc *docs.Policy, kind string, ports []docs.Range, accounts []string, now time.Time) error {
	matches := func(g docs.Grant) bool { return g.Grantee.Type == kind }
	i := slices.IndexFunc(doc.Grants, matches)
	if len(ports) == 0 {
		if i < 0 {
			return clierr.UsageError("%s", ingressMsg.T("missing", meshMsg.T(kind)))
		}
		doc.Grants = slices.DeleteFunc(doc.Grants, matches)
		return nil
	}
	who := docs.Grantee{Type: kind}
	if i < 0 {
		g := docs.DefaultGrant(uuid.NewString(), who, docs.Ports{Ranges: ports}, now)
		g.SSHAccounts = accounts
		doc.Grants = append(doc.Grants, g)
		return nil
	}
	g := &doc.Grants[i]
	if slices.ContainsFunc(doc.Grants[i+1:], matches) || g.Grantee != who || g.DeviceKey != "" || !policy.GrantActive(g.ExpiresAt, now) {
		return clierr.UsageError("%s", ingressMsg.T("invalid", meshMsg.T(kind)))
	}
	g.Ports, g.SSHAccounts = docs.Ports{Ranges: ports}, accounts
	return nil
}
