//go:build connect2

package machinecmd

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

var roleMsg = i18n.Register("machinecmd.mesh.role", i18n.Catalog{
	"role":         {En: "Let everyone with this Portal role connect, by role name or UUID (for example Member). Needs --role-port.", Zh: "開放給擁有這個 Portal 角色的所有人，可填角色名稱或 UUID（例如 Member），需搭配 --role-port"},
	"ports":        {En: "Replace the role's ports. Repeat TCP:445 or UDP:8000-8010, or use all for all TCP/UDP ports and ping. SSH logins stay separate.", Zh: "取代該角色的連接埠，可重複指定 TCP:445、UDP:8000-8010。all 開放所有 TCP／UDP 與 ping，SSH 帳號另行授權"},
	"no_idle":      {En: "Keep the role's access until it is removed, instead of ending it after 30 days without use", Zh: "讓該角色的授權持續有效直到移除，不因 30 天沒有使用而失效"},
	"remove":       {En: "Remove all grants for this role from this machine", Zh: "移除這台機器給該角色的所有授權"},
	"one":          {En: "Name one role, with --role and --role-port or with --remove-role.", Zh: "請指定一個角色：--role 搭配 --role-port，或使用 --remove-role。"},
	"unknown_hint": {En: "use the role's whole name; administrators see them with hsulab role list", Zh: "請填完整的角色名稱；管理員可用 hsulab role list 查看"},
	"unknown":      {En: "No Portal role is named %s", Zh: "找不到名為 %s 的 Portal 角色"},
})

type meshRoleFlags struct {
	role, remove string
	ports        []string
	noIdle       bool
}

func (f *meshRoleFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.role, "role", "", roleMsg.T("role"))
	cmd.Flags().StringArrayVar(&f.ports, "role-port", nil, roleMsg.T("ports"))
	cmd.Flags().StringVar(&f.remove, "remove-role", "", roleMsg.T("remove"))
	cmd.Flags().BoolVar(&f.noIdle, "no-idle-expiry", false, roleMsg.T("no_idle"))
	cmd.MarkFlagsRequiredTogether("role", "role-port")
	cmd.MarkFlagsMutuallyExclusive("role", "remove-role")
}

// parse checks the ports before anything is asked of the network. The role is still a name.
func (f meshRoleFlags) parse() (meshGrantEdit, error) {
	edit := meshGrantEdit{kind: "role"}
	if f.role == "" && f.remove == "" {
		if len(f.ports) > 0 || f.noIdle {
			return edit, clierr.UsageError("%s", roleMsg.T("one"))
		}
		return edit, nil
	}
	if (f.role != "") == (f.remove != "") || f.remove != "" && (len(f.ports) > 0 || f.noIdle) {
		return edit, clierr.UsageError("%s", roleMsg.T("one"))
	}
	edit.id, edit.remove, edit.noIdle = f.role+f.remove, f.remove != "", f.noIdle
	if edit.remove {
		return edit, nil
	}
	var err error
	edit.ports, err = groupPorts(f.ports)
	return edit, err
}

type directoryRole struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// matchRole wants the whole name: a search for Member also returns Website member.
func matchRole(roles []directoryRole, name string) (directoryRole, error) {
	var found []directoryRole
	for _, r := range roles {
		if strings.EqualFold(r.Name, name) || strings.EqualFold(r.ID, name) {
			found = append(found, r)
		}
	}
	if len(found) != 1 || uuid.Validate(found[0].ID) != nil {
		return directoryRole{}, &clierr.Error{Exit: clierr.ExitNotFound, Code: "role_not_found", Message: roleMsg.T("unknown", name), Hint: roleMsg.T("unknown_hint")}
	}
	return found[0], nil
}

// resolveRole turns the edit's role name into its ID. A UUID is used as it is; Connect refuses an unknown one.
func resolveRole(ctx context.Context, api *connectapi.ClientWithResponses, edit *meshGrantEdit) (directoryRole, error) {
	if edit.id == "" {
		return directoryRole{}, nil
	}
	if id, err := uuid.Parse(edit.id); err == nil && id != uuid.Nil {
		edit.id = id.String()
		return directoryRole{ID: edit.id}, nil
	}
	include := connectapi.Roles
	resp, err := api.SearchPeopleWithResponse(ctx, &connectapi.SearchPeopleParams{Q: edit.id, Include: &include})
	if err != nil {
		return directoryRole{}, err
	}
	if resp.StatusCode() != http.StatusOK {
		return directoryRole{}, apiError(resp.StatusCode(), resp.Body)
	}
	var body struct {
		Roles []directoryRole `json:"roles"`
	}
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		return directoryRole{}, err
	}
	role, err := matchRole(body.Roles, edit.id)
	if err != nil {
		return role, err
	}
	edit.id = role.ID
	return role, nil
}

// joinsWithDefaults reports whether a first draft holds only what adding a machine always allows: the owner's
// other personal machines, without SSH, or nobody at all. Anything else is reviewed in `machine mesh`.
func joinsWithDefaults(doc docs.Policy) bool {
	if doc.Version != 1 {
		return false
	}
	for _, g := range doc.Grants {
		if g.Grantee != (docs.Grantee{Type: "owner-machines"}) || len(g.SSHAccounts) > 0 {
			return false
		}
	}
	return len(doc.Grants) <= 1
}
