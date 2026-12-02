package updatecmd

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

// installPS1 is the per-user install command for Windows.
const installPS1 = "irm https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.ps1 | iex"

var msg = i18n.Register("updatecmd", i18n.Catalog{
	"not_writable":           {En: "Update failed: no permission to write %s", Zh: "更新失敗：沒有寫入 %s 的權限"},
	"update_failed":          {En: "Update failed: %v", Zh: "更新失敗：%v"},
	"hint_not_writable_unix": {En: "run `sudo hsulab update`, or reinstall into a folder you own with install.sh", Zh: "請執行 sudo hsulab update，或用 install.sh 重新安裝到你擁有的資料夾"},
	"hint_not_writable_windows": {
		En: "open PowerShell with \"Run as administrator\" and run `hsulab update`, or reinstall for your account: %s",
		Zh: "用「以系統管理員身分執行」開啟 PowerShell 後執行 hsulab update，或改為只裝給自己：%s",
	},
	"label_installed":          {En: "Installed", Zh: "已安裝"},
	"label_latest":             {En: "Latest", Zh: "最新版本"},
	"label_note":               {En: "Note", Zh: "附註"},
	"label_update":             {En: "Update", Zh: "更新"},
	"label_updated":            {En: "Updated", Zh: "已更新"},
	"label_completion":         {En: "Completion", Zh: "自動完成"},
	"dev_build_note":           {En: "development build; install a release to use `hsulab update`", Zh: "開發版；安裝正式版才能使用 hsulab update"},
	"update_available":         {En: "available — run `hsulab update`", Zh: "有新版本，請執行 hsulab update"},
	"up_to_date":               {En: "up to date", Zh: "已是最新版本"},
	"dev_build":                {En: "This is a development build (%s); install a release first", Zh: "這是開發版（%s），請先安裝正式版"},
	"confirm_update":           {En: "Update %s from %s to %s?", Zh: "要把 %s 從 %s 更新到 %s 嗎？"},
	"downloading":              {En: "Downloading and verifying %s…", Zh: "正在下載並驗證 %s…"},
	"completion_not_refreshed": {En: "Couldn't refresh shell completion (%v); run `hsulab completion install` again", Zh: "無法更新自動完成（%v），請重新執行 hsulab completion install"},
	"completion_refreshed":     {En: "refreshed for %s", Zh: "已更新：%s"},
})
