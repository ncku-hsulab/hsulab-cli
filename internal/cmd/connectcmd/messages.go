package connectcmd

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("connectcmd", i18n.Catalog{
	// adminforward.go (PROTOCOL.md 12.28)
	"forward_as_admin_only": {En: "Only --as-admin is supported; mount services shared with you with hsulab connect service mount", Zh: "目前只支援 --as-admin；分享給你的服務請用 hsulab connect service mount"},
	"forward_needs_device":  {En: "This computer has no device key, which an administrator's connection is bound to", Zh: "這台電腦沒有裝置金鑰，管理員連線需要它"},
	"as_admin":              {En: "Portal administrator", Zh: "Portal 管理員"},
	"admin_forward_refused": {En: "%s.%s refused the connection: check that you are still an administrator and that the owner still allows it", Zh: "%s.%s 拒絕了連線：請確認你仍是管理員，且擁有者仍允許"},
	"daemon_not_running":    {En: "hsulabd isn't running", Zh: "hsulabd 沒有在執行"},
	"daemon_install_unix":   {En: "Start it with `hsulab daemon install`", Zh: "執行 `hsulab daemon install` 啟動"},
	"daemon_install_win":    {En: "Open PowerShell with “Run as administrator” and run `hsulab daemon install`", Zh: "用「以系統管理員身分執行」開啟 PowerShell，再執行 `hsulab daemon install`"},
	"bad_machine_name":      {En: "Machine names use only letters, digits and hyphens", Zh: "機器名稱只能使用英文字母、數字與連字號"},
	"bad_service_names":     {En: "Service and machine names use only letters, digits and hyphens", Zh: "服務與機器名稱只能使用英文字母、數字與連字號"},
	"machine_not_found":     {En: "No reachable machine named %q", Zh: "找不到可連線的機器 %q"},
	"trust_question":        {En: "Trust the new encryption key of %s? Only do this if you reinstalled or reset that machine yourself.", Zh: "信任 %s 的新加密金鑰嗎？只有在你本人重新安裝或重設了這台機器時才應信任。"},
	"port_range":            {En: "--port must be between 1 and 65535", Zh: "--port 必須介於 1 到 65535"},
	"service_form":          {En: "Name the service as <service>.<machine>, e.g. jupyter.gpu1", Zh: "服務請寫成 <服務>.<機器>，例如 jupyter.gpu1"},
	"port_number":           {En: "Port must be a number between 1 and 65535", Zh: "連接埠必須是 1 到 65535 的數字"},
	"any_port_owner_only":   {En: "Any-port access is only for the machine's owner", Zh: "只有機器擁有者可以開放任意連接埠"},
	"no_device_fix":         {En: "Run `hsulab auth login`, then try again", Zh: "執行 `hsulab auth login` 後再試一次"},
	"local_port_in_use":     {En: "Can't listen on %s: another program uses that port; choose another with --port", Zh: "無法在 %s 監聽：這個連接埠已被其他程式使用，請用 --port 換一個"},
	"local_port_permission": {En: "The system doesn't let hsulab open %s for this port; choose another port", Zh: "系統不允許 hsulab 在 %s 開啟這個連接埠，請換一個連接埠"},
	"local_port_failed":     {En: "Can't listen on %s; hsulabd may need a restart", Zh: "無法在 %s 監聽；可能需要重新啟動 hsulabd"},
	"no_services_hint": {
		En: "No published services. For machines or SSH use: hsulab connect machine list / hsulab connect ssh status",
		Zh: "沒有已發布的服務；查設備或 SSH 請用 connect machine list／connect ssh status",
	},
	// ports.go and ports_agent.go (owner ports: persistent, served by the per-user agent)
	"no_device_port":       {En: "This computer has no device key, so an owner port cannot be kept open here", Zh: "這台電腦沒有裝置金鑰，無法在這裡保持連接埠開啟"},
	"port_service_mounted": {En: "%s is a declared service of %s and hsulabd already mounts it here; nothing to add", Zh: "%s 是 %s 已宣告的服務，hsulabd 已在這裡掛載，不需另外開啟"},
	"port_is_service":      {En: "Port %d is the declared service %s of %s: mount it with hsulab connect service mount %s", Zh: "連接埠 %d 是已宣告的服務 %s（%s）：請用 hsulab connect service mount %s 掛載"},
	"port_not_open":        {En: "%s port %d is not kept open on this computer", Zh: "這台電腦沒有保持 %s 的連接埠 %d 開啟"},
	"agent_install_failed": {En: "Could not start the background agent: %v", Zh: "無法啟動背景代理程式：%v"},
	"agent_stop_failed":    {En: "Could not stop the background agent: %v", Zh: "無法停止背景代理程式：%v"},
})
