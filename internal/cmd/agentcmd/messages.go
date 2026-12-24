package agentcmd

import (
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

var msg = i18n.Register("agentcmd", i18n.Catalog{
	"dir_with_target":  {En: "--dir and --target can't be combined", Zh: "--dir 和 --target 不能同時使用"},
	"label_skill":      {En: "Skill", Zh: "Skill"},
	"unknown_target":   {En: "Unknown --target %q (use claude or codex)", Zh: "沒有 --target %q（請用 claude 或 codex）"},
	"no_home":          {En: "Can't find your home folder (%v); pass --dir", Zh: "找不到家目錄（%v），請加上 --dir"},
	"skill_exists":     {En: "A different version of the skill is already installed: %s", Zh: "已安裝不同版本的 skill：%s"},
	"hint_force":       {En: "pass --force to replace it with this version", Zh: "加上 --force 以這個版本取代"},
	"status_outdated":  {En: "Outdated", Zh: "不是最新"},
	"not_remembered":   {En: "Installed, but hsulab update won't refresh it: %v", Zh: "已安裝，但 hsulab update 不會更新它：%v"},
	"status_created":   {En: "Created", Zh: "已建立"},
	"status_updated":   {En: "Updated", Zh: "已更新"},
	"status_unchanged": {En: "Unchanged", Zh: "未變更"},
})

// fileStatus labels an installed file's status for people; unknown statuses are capitalized.
func fileStatus(status string) string {
	if _, ok := msg["status_"+status]; ok {
		return msg.T("status_" + status)
	}
	if status == "" {
		return status
	}
	return strings.ToUpper(status[:1]) + status[1:]
}
