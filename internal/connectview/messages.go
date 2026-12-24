package connectview

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("connectview", i18n.Catalog{
	"machine_not_found":      {En: "No machine named %s that you can use", Zh: "沒有你可以使用的機器 %s"},
	"hint_machine_list":      {En: "See what you can use: hsulab connect service list", Zh: "查看可以使用的服務：hsulab connect service list"},
	"machine_ambiguous":      {En: "Several machines are named %s", Zh: "有多台機器叫 %s"},
	"hint_machine_ambiguous": {En: "Use the machine ID instead: %s", Zh: "請改用機器 ID：%s"},
	"not_joined":             {En: "This computer hasn't joined HsuLab Connect", Zh: "這台電腦還沒加入 HsuLab Connect"},
	"hint_not_joined":        {En: "Join it: hsulab connect machine add", Zh: "加入這台電腦：hsulab connect machine add"},
	"no_address":             {En: "%s has no Connect address yet", Zh: "%s 還沒有 Connect 位址"},
	"hint_no_address":        {En: "Turn it on: hsulab connect machine mesh %s --sign", Zh: "開啟連線：hsulab connect machine mesh %s --sign"},
	"computer_no_address":    {En: "This computer has no Connect address yet", Zh: "這台電腦還沒有 Connect 位址"},
	"hint_ask_owner":         {En: "Ask the machine's owner to share it with you", Zh: "請機器擁有者分享給你"},
	"offline":                {En: "%s is offline", Zh: "%s 離線中"},
	"hint_offline":           {En: "Turn it on, then run on it: hsulab daemon status", Zh: "開機後在那台執行：hsulab daemon status"},
	"not_shared":             {En: "Port %d on %s isn't shared with you", Zh: "連接埠 %d（%s）沒有分享給你"},
	"hint_share_own":         {En: "Review its access: hsulab connect machine mesh %s", Zh: "檢查存取權限：hsulab connect machine mesh %s"},
	"no_system_network":      {En: "Programs on this computer can't reach %s through Connect yet", Zh: "這台電腦的程式還不能透過 Connect 連到 %s"},
	"hint_no_system_network": {En: "Check hsulabd: hsulab daemon status. On the lab network, the machine's lab address works too", Zh: "請檢查 hsulabd：hsulab daemon status。在實驗室網路內，也可以改用機器的實驗室位址"},
	"not_connected":          {En: "This computer has no Connect link to %s right now", Zh: "這台電腦目前沒有連上 %s"},
	"hint_not_connected":     {En: "Try again in a moment", Zh: "請稍後再試"},
	"unreachable":            {En: "Nothing answers on port %d of %s", Zh: "連接埠 %d（%s）沒有回應"},
	"hint_unreachable":       {En: "Check that the service runs on %s and listens on port %d", Zh: "請確認 %s 上的服務已啟動，並使用連接埠 %d"},
})
