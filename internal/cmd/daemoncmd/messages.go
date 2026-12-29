package daemoncmd

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("daemon", i18n.Catalog{
	"asking_sudo":        {En: "Installing the system service needs administrator rights; asking sudo.", Zh: "安裝系統服務需要系統管理員權限，正在透過 sudo 執行。"},
	"needs_admin":        {En: "This needs administrator rights.", Zh: "這個操作需要系統管理員權限。"},
	"hint_admin_unix":    {En: "run: sudo %s", Zh: "請執行：sudo %s"},
	"hint_install_unix":  {En: "run: %s (it asks for sudo)", Zh: "請執行：%s（會透過 sudo 要求密碼）"},
	"hint_admin_windows": {En: "open PowerShell with \"Run as administrator\" and run: %s", Zh: "用「以系統管理員身分執行」開啟 PowerShell，再執行：%s"},
	"not_running":        {En: "hsulabd isn't running.", Zh: "hsulabd 沒有在執行。"},
	"install_plan": {
		En: "This will:\n  - copy hsulab to %s\n  - create %s (owner only) and record %s as the owner\n  - register and start the hsulabd service\nIt doesn't add the machine.",
		Zh: "將會：\n  - 複製 hsulab 到 %s\n  - 建立 %s（僅擁有者可讀），並記錄 %s 為擁有者\n  - 註冊並啟動 hsulabd 服務\n不會加入這台機器。",
	},
	"confirm_install":            {En: "Install hsulabd?", Zh: "要安裝 hsulabd 嗎？"},
	"install_failed":             {En: "Install failed: %v", Zh: "安裝失敗：%v"},
	"installed":                  {En: "Installed hsulabd, owner %s", Zh: "已安裝 hsulabd，擁有者 %s"},
	"confirm_uninstall":          {En: "Stop and remove hsulabd?", Zh: "要停止並移除 hsulabd 嗎？"},
	"confirm_purge":              {En: "Stop hsulabd and delete its machine key, policy and ledger? This can't be undone.", Zh: "要停止 hsulabd 並刪除機器金鑰、政策和紀錄嗎？這無法復原。"},
	"uninstalled":                {En: "Uninstalled hsulabd", Zh: "已移除 hsulabd"},
	"installed_not_running":      {En: "hsulabd is installed but unreachable. Check the service and local installation account. An administrator can use hsulab daemon handoff <local-user>.", Zh: "無法存取已安裝的 hsulabd。請檢查服務及本機安裝帳號。若要交接，請由管理員執行 hsulab daemon handoff <本機帳號>。"},
	"not_installed":              {En: "hsulabd isn't installed", Zh: "尚未安裝 hsulabd"},
	"status_line":                {En: "hsulabd %s, connected: %s", Zh: "hsulabd %s，已連線：%s"},
	"names_unavailable":          {En: "hsulab.internal names do not work in other programs (%s). `hsulab connect dial` and Connect addresses still work.", Zh: "其他程式無法使用 hsulab.internal 名稱（%s）。`hsulab connect dial` 與 Connect 位址仍可使用。"},
	"log_location":               {En: "log: %s", Zh: "日誌：%s"},
	"machine_key":                {En: "machine key %s", Zh: "機器金鑰 %s"},
	"genesis_portal_unreachable": {En: "This machine can't reach the Portal. Check its network and try again.", Zh: "這台機器連不到 Portal，請檢查網路後再試一次。"},
	"bad_genesis":                {En: "Can't read the genesis request: %v", Zh: "無法讀取 genesis 請求：%v"},
	"bad_reset_lock":             {En: "Can't read the reset-lock request: %v", Zh: "無法讀取 reset-lock 請求：%v"},
	"policy_accepted":            {En: "Accepted policy version %s", Zh: "已接受政策版本 %s"},
	"label_result":               {En: "Result", Zh: "結果"},
	"yes":                        {En: "yes", Zh: "是"},
	"no":                         {En: "no", Zh: "否"},
})
