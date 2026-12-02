package completioncmd

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("completion", i18n.Catalog{
	"scripts_blocked": {
		En: "PowerShell won't load profile scripts (execution policy %s), so completion isn't set up.",
		Zh: "PowerShell 不會載入設定檔指令碼（執行原則 %s），所以沒有設定自動完成。",
	},
	"hint_scripts_blocked": {
		En: "To turn it on: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned, then hsulab completion install",
		Zh: "要開啟：執行 Set-ExecutionPolicy -Scope CurrentUser RemoteSigned，再執行 hsulab completion install",
	},
	"write_blocked": {En: "Can't write %s", Zh: "無法寫入 %s"},
	"hint_write_blocked": {
		En: "check that you own the file, or add this line yourself: %s",
		Zh: "請確認檔案屬於你，或自行加入這一行：%s",
	},
	"hint_write_blocked_windows": {
		En: "Windows Security may be protecting Documents: allow hsulab.exe under Ransomware protection > Controlled folder access, or add this line to your profile yourself: %s",
		Zh: "可能是 Windows 安全性保護了「文件」資料夾：在「勒索軟體防護 > 受控制資料夾存取權」允許 hsulab.exe，或自行在設定檔加入：%s",
	},
	"unknown_shell":         {En: "Unknown shell %q (use %s)", Zh: "不支援 %q（可用：%s）"},
	"unknown_shell_env":     {En: "Can't tell your shell from $SHELL; pass --shell (%s)", Zh: "無法從 $SHELL 判斷你的 shell，請加上 --shell（%s）"},
	"unknown_shell_env_all": {En: "Can't tell your shell from $SHELL; pass --shell or --all", Zh: "無法從 $SHELL 判斷你的 shell，請加上 --shell 或 --all"},
	"shell_or_all":          {En: "Use either --shell or --all", Zh: "--shell 和 --all 只能擇一"},
	"set_up":                {En: "Shell completion for %s set up in %s (undo: hsulab completion uninstall --shell %s).", Zh: "%s 自動完成已設定在 %s（復原：hsulab completion uninstall --shell %s）。"},
	"label_shell":           {En: "Shell", Zh: "Shell"},
	"label_script":          {En: "Script", Zh: "指令碼"},
	"label_added_to":        {En: "Added to", Zh: "加入到"},
	"label_next":            {En: "Next", Zh: "下一步"},
	"label_refreshed":       {En: "Refreshed", Zh: "已更新"},
	"next_open_shell":       {En: "open a new shell; undo with `hsulab completion uninstall --shell %s`", Zh: "開新的 shell 即可使用；復原：hsulab completion uninstall --shell %s"},
	"col_shell":             {En: "SHELL", Zh: "SHELL"},
	"col_installed":         {En: "INSTALLED", Zh: "已安裝"},
	"col_script":            {En: "SCRIPT", Zh: "指令碼"},
	"col_rc_block":          {En: "RC BLOCK", Zh: "設定區塊"},
	"col_removed":           {En: "REMOVED", Zh: "已移除"},
	"block_not_needed":      {En: "not needed", Zh: "不需要"},
	"block_missing":         {En: "missing in %s", Zh: "%s 中沒有"},
	"yes":                   {En: "yes", Zh: "是"},
	"no":                    {En: "no", Zh: "否"},
})
