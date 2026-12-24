//go:build connect2

package machinecmd

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

var groupMsg = i18n.Register("machinecmd.mesh.group", i18n.Catalog{
	"group":     {En: "Grant a group UUID access on this machine. Without --group-port, new grants allow all TCP/UDP ports and ping. Existing grants stay unchanged. Sign each machine separately.", Zh: "指定機器群組 UUID。省略 --group-port 時，新授權預設開放所有 TCP／UDP 與 ping，既有授權維持原設定。每台機器須分別簽署"},
	"ports":     {En: "Replace the group's ports. Repeat TCP:8080 or UDP:8000-8010, or use all for all TCP/UDP ports and ping. SSH logins stay separate.", Zh: "取代群組連接埠，可重複指定 TCP:8080、UDP:8000-8010。all 開放所有 TCP／UDP 與 ping，SSH 帳號另行授權"},
	"remove":    {En: "Remove all grants for this group UUID from this machine", Zh: "依群組 UUID 移除這台機器給該群組的所有授權"},
	"uuid":      {En: "Specify one group UUID with --group or --remove-group.", Zh: "請用 --group 或 --remove-group 指定一個群組 UUID。"},
	"invalid":   {En: "Use --group-port TCP:8080 or UDP:8000-8010 with ports 1–65535. Use all alone.", Zh: "請用 --group-port TCP:8080 或 UDP:8000-8010，連接埠限 1–65535。all 必須單獨使用。"},
	"missing":   {En: "This machine has no grant for that group or role.", Zh: "這台機器尚未授權給該對象。"},
	"ambiguous": {En: "This group or role has multiple grants. Review them separately before making changes.", Zh: "該對象有多筆授權，請先逐筆檢視。"},
	"expired":   {En: "This grant has expired. Remove it before granting access again.", Zh: "這筆授權已到期，請先移除再重新授權。"},
	"ssh":       {En: "This grant has SSH accounts. Keep TCP 22 or remove the grant before changing access.", Zh: "這筆授權已有 SSH 帳號，請保留 TCP 22 或先移除授權。"},
})

type meshGroupFlags struct {
	group, remove, ports []string
}

func (f *meshGroupFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringArrayVar(&f.group, "group", nil, groupMsg.T("group"))
	cmd.Flags().StringArrayVar(&f.ports, "group-port", nil, groupMsg.T("ports"))
	cmd.Flags().StringArrayVar(&f.remove, "remove-group", nil, groupMsg.T("remove"))
	cmd.MarkFlagsMutuallyExclusive("group-port", "remove-group")
	cmd.MarkFlagsMutuallyExclusive("group", "remove-group")
}

// meshGrantEdit changes the ports of the one grant for a group or a role.
type meshGrantEdit struct {
	kind         string
	id           string
	remove       bool
	defaultPorts bool
	noIdle       bool
	ports        docs.Ports
}

func (f meshGroupFlags) parse() (meshGrantEdit, error) {
	edit := meshGrantEdit{kind: "group"}
	if len(f.group)+len(f.remove)+len(f.ports) == 0 {
		return edit, nil
	}
	ids := f.group
	if len(f.remove) > 0 {
		ids = f.remove
		edit.remove = true
	}
	if len(f.group)+len(f.remove) != 1 || edit.remove && len(f.ports) != 0 {
		return edit, clierr.UsageError("%s", groupMsg.T("uuid"))
	}
	id, err := uuid.Parse(ids[0])
	if err != nil || id == uuid.Nil || !strings.EqualFold(id.String(), ids[0]) {
		return edit, clierr.UsageError("%s", groupMsg.T("uuid"))
	}
	edit.id = id.String()
	if !edit.remove && len(f.ports) == 0 {
		edit.defaultPorts = true
	} else if !edit.remove {
		edit.ports, err = groupPorts(f.ports)
	}
	return edit, err
}

func groupPorts(values []string) (docs.Ports, error) {
	if len(values) == 1 && values[0] == "all" {
		return docs.Ports{All: true}, nil
	}
	invalid := clierr.UsageError("%s", groupMsg.T("invalid"))
	if len(values) == 0 {
		return docs.Ports{}, invalid
	}
	ports := docs.Ports{Ranges: make([]docs.Range, 0, len(values))}
	for _, arg := range values {
		proto, span, ok := strings.Cut(arg, ":")
		proto = strings.ToUpper(proto)
		if !ok || (proto != "TCP" && proto != "UDP") {
			return docs.Ports{}, invalid
		}
		lo, hi, interval := strings.Cut(span, "-")
		if !interval {
			hi = lo
		}
		from, err := strconv.ParseUint(lo, 10, 16)
		if err != nil || from == 0 || strconv.FormatUint(from, 10) != lo {
			return docs.Ports{}, invalid
		}
		to, err := strconv.ParseUint(hi, 10, 16)
		if err != nil || to < from || strconv.FormatUint(to, 10) != hi {
			return docs.Ports{}, invalid
		}
		ports.Ranges = append(ports.Ranges, docs.Range{Proto: proto, From: uint16(from), To: uint16(to)})
	}
	return ports, nil
}

// An edit changes ports only. Keeping the ID and activation time preserves
// the target's idle clock. Only an explicit removal retires an existing ID.
func (e meshGrantEdit) apply(doc *docs.Policy, now time.Time) error {
	if e.id == "" {
		return nil
	}
	matches := func(g docs.Grant) bool { return g.Grantee.Type == e.kind && g.Grantee.ID == e.id }
	i := slices.IndexFunc(doc.Grants, matches)
	if e.remove {
		if i < 0 {
			return clierr.UsageError("%s", groupMsg.T("missing"))
		}
		doc.Grants = slices.DeleteFunc(doc.Grants, matches)
		return nil
	}
	if i < 0 {
		if e.defaultPorts {
			e.ports = docs.Ports{All: true}
		}
		g := docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: e.kind, ID: e.id}, e.ports, now)
		if e.noIdle {
			g.IdleExpiry = 0
		}
		doc.Grants = append(doc.Grants, g)
		return nil
	}
	if slices.ContainsFunc(doc.Grants[i+1:], matches) {
		return clierr.UsageError("%s", groupMsg.T("ambiguous"))
	}
	g := &doc.Grants[i]
	if !policy.GrantActive(g.ExpiresAt, now) {
		return clierr.UsageError("%s", groupMsg.T("expired"))
	}
	if e.defaultPorts {
		return nil
	}
	if len(g.SSHAccounts) > 0 && !e.ports.All && !slices.ContainsFunc(e.ports.Ranges, func(r docs.Range) bool { return r.Proto == "TCP" && r.From <= 22 && r.To >= 22 }) {
		return clierr.UsageError("%s", groupMsg.T("ssh"))
	}
	g.Ports = e.ports
	if e.noIdle {
		g.IdleExpiry = 0
	}
	return nil
}
