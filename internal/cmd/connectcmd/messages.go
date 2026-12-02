package connectcmd

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("connectcmd", i18n.Catalog{
	"daemon_not_running":  {En: "hsulabd isn't running", Zh: "hsulabd 沒有在執行"},
	"daemon_install_unix": {En: "Start it with `sudo hsulab daemon install`", Zh: "執行 `sudo hsulab daemon install` 啟動"},
	"daemon_install_win":  {En: "Open PowerShell with “Run as administrator” and run `hsulab daemon install`", Zh: "用「以系統管理員身分執行」開啟 PowerShell，再執行 `hsulab daemon install`"},
	"bad_machine_name":    {En: "Machine names use only letters, digits and hyphens", Zh: "機器名稱只能使用英文字母、數字與連字號"},
	"bad_service_names":   {En: "Service and machine names use only letters, digits and hyphens", Zh: "服務與機器名稱只能使用英文字母、數字與連字號"},
	"machine_not_found":   {En: "No reachable machine named %q", Zh: "找不到可連線的機器 %q"},
	"trust_question":      {En: "Trust the new encryption key of %s? Only do this if you reinstalled or reset that machine yourself.", Zh: "信任 %s 的新加密金鑰嗎？只有在你本人重新安裝或重設了這台機器時才應信任。"},
	"port_on_only":        {En: "--port applies only to connect on", Zh: "--port 只能用於 connect on"},
	"port_range":          {En: "--port must be between 1 and 65535", Zh: "--port 必須介於 1 到 65535"},
	"service_form":        {En: "Name the service as <service>.<machine>, e.g. jupyter.gpu1", Zh: "服務請寫成 <服務>.<機器>，例如 jupyter.gpu1"},
	"port_number":         {En: "Port must be a number between 1 and 65535", Zh: "連接埠必須是 1 到 65535 的數字"},
	"any_port_owner_only": {En: "Any-port access is only for the machine's owner", Zh: "只有機器擁有者可以開放任意連接埠"},
	"for_at_most_24h":     {En: "--for is at most 24h", Zh: "--for 最多 24h"},
})
