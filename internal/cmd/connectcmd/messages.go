package connectcmd

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("connectcmd", i18n.Catalog{
	"mesh_host":             {En: "Use a machine name such as gpu1 or gpu1.hsulab.internal", Zh: "請輸入機器名稱，例如 gpu1 或 gpu1.hsulab.internal"},
	"mesh_owner_required":   {En: "Use this computer’s owner account to connect", Zh: "請用這台電腦的擁有者帳號連線"},
	"mesh_unavailable":      {En: "Check that the machine is online and the port is shared with you", Zh: "請確認機器已上線，且已分享這個連接埠給你"},
	"hint_mesh_unavailable": {En: "see machines: hsulab connect machine list; see who may connect: hsulab connect machine mesh <machine>", Zh: "查看機器：hsulab connect machine list；查看誰能連線：hsulab connect machine mesh <機器>"},
	"mesh_unsupported":      {En: "Update hsulabd to a version with Connect 2", Zh: "請將 hsulabd 更新到支援 Connect 2 的版本"},
	"mesh_disconnected":     {En: "The Connect session ended unexpectedly", Zh: "Connect 連線中斷"},
	// adminforward.go (PROTOCOL.md 12.28)
	"forward_as_admin_only":   {En: "Only --as-admin is supported; mount services shared with you with hsulab connect service mount", Zh: "目前只支援 --as-admin；分享給你的服務請用 hsulab connect service mount"},
	"forward_needs_device":    {En: "This computer has no device key, which an administrator's connection is bound to", Zh: "這台電腦沒有裝置金鑰，管理員連線需要它"},
	"as_admin":                {En: "Portal administrator", Zh: "Portal 管理員"},
	"admin_forward_refused":   {En: "%s.%s refused the connection: check that you are still an administrator and that the owner still allows it", Zh: "%s.%s 拒絕了連線：請確認你仍是管理員，且擁有者仍允許"},
	"daemon_not_running":      {En: "hsulabd isn't running", Zh: "hsulabd 沒有在執行"},
	"daemon_install_unix":     {En: "Start it with `hsulab daemon install`", Zh: "執行 `hsulab daemon install` 啟動"},
	"daemon_install_win":      {En: "Open PowerShell with “Run as administrator” and run `hsulab daemon install`", Zh: "用「以系統管理員身分執行」開啟 PowerShell，再執行 `hsulab daemon install`"},
	"bad_machine_name":        {En: "Machine names use only letters, digits and hyphens", Zh: "機器名稱只能使用英文字母、數字與連字號"},
	"bad_service_names":       {En: "Service and machine names use only letters, digits and hyphens", Zh: "服務與機器名稱只能使用英文字母、數字與連字號"},
	"machine_not_found":       {En: "No reachable machine named %q", Zh: "找不到可連線的機器 %q"},
	"trust_question":          {En: "Trust the new encryption key of %s? Only do this if you reinstalled or reset that machine yourself.", Zh: "信任 %s 的新加密金鑰嗎？只有在你本人重新安裝或重設了這台機器時才應信任。"},
	"port_on_only":            {En: "--port applies only to connect service mount", Zh: "--port 只能用於 connect service mount"},
	"port_range":              {En: "--port must be between 1 and 65535", Zh: "--port 必須介於 1 到 65535"},
	"service_form":            {En: "Name the service as <service>.<machine>, e.g. jupyter.gpu1", Zh: "服務請寫成 <服務>.<機器>，例如 jupyter.gpu1"},
	"port_number":             {En: "Port must be a number between 1 and 65535", Zh: "連接埠必須是 1 到 65535 的數字"},
	"any_port_owner_only":     {En: "Any-port access is only for the machine's owner", Zh: "只有機器擁有者可以開放任意連接埠"},
	"no_device_declared_only": {En: "This computer has no signed-in device, so only declared services can be used", Zh: "這台電腦沒有登入裝置，只能使用已宣告的服務"},
	"no_device_fix":           {En: "Run `hsulab auth login`, then try again", Zh: "執行 `hsulab auth login` 後再試一次"},
	"port_closed":             {En: "Closed %s port %d", Zh: "已關閉 %s 的連接埠 %d"},
	"port_open_daemon":        {En: "%s:%d is open for %d minutes", Zh: "%s:%d 已開放 %d 分鐘"},
	"local_port_in_use":       {En: "Can't listen on %s; choose another with --local-port", Zh: "無法在 %s 監聽，請用 --local-port 換一個"},
	"port_refused":            {En: "%s refused port %d. Its policy must allow any-port access for its owner", Zh: "%s 拒絕了連接埠 %d。機器政策必須允許擁有者使用任意連接埠"},
	"no_services_hint": {
		En: "No published services. For machines or SSH use: hsulab connect machine list / hsulab connect ssh status",
		Zh: "沒有已發布的服務；查設備或 SSH 請用 connect machine list／connect ssh status",
	},
	"for_at_most_24h": {En: "--for is at most 24h", Zh: "--for 最多 24h"},
})
