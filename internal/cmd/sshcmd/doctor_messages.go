package sshcmd

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

// dmsg holds the doctor's hints (`hsulab connect doctor`).
var dmsg = i18n.Register("sshdoctor", i18n.Catalog{
	"col_stage":            {En: "STAGE", Zh: "階段"},
	"col_transport":        {En: "TRANSPORT", Zh: "傳輸"},
	"col_result":           {En: "RESULT", Zh: "結果"},
	"col_next":             {En: "NEXT", Zh: "下一步"},
	"f_relay":              {En: "relay", Zh: "中繼站"},
	"f_proxy":              {En: "proxy", Zh: "代理"},
	"f_machine":            {En: "machine", Zh: "機器"},
	"f_result":             {En: "result", Zh: "結論"},
	"dr_ok":                {En: "Nothing failed", Zh: "沒有發現問題"},
	"dr_no_device":         {En: "This computer has no device key, so ssh goes through hsulabd here and the relay checks stop before TLS. Run hsulab connect ssh setup to test the relay from this computer", Zh: "這台電腦沒有裝置金鑰，ssh 會經由 hsulabd，中繼站檢查在 TLS 前停止。執行 hsulab connect ssh setup 後才能從這台測試中繼站"},
	"dr_relay_unreachable": {En: "No transport reached the relay. Each transport's first failure is listed; fix the network side before the machine", Zh: "沒有任何傳輸方式連上中繼站。上面列出每種方式第一個失敗的階段；先處理網路端，再查目標機器"},
	"dr_no_machine":        {En: "Name a machine to test the tunnel and its sshd: hsulab connect doctor <machine>", Zh: "指定機器才會測試通道與 sshd：hsulab connect doctor <機器>"},
	"dr_earlier_failed":    {En: "Not run: an earlier stage failed", Zh: "未執行：前一階段失敗"},
	"dr_no_address":        {En: "No address is set for this transport", Zh: "這種傳輸方式沒有設定位址"},
	"dr_via_proxy":         {En: "Not run: the WebSocket goes through the proxy %s", Zh: "未執行：WebSocket 經由代理 %s"},
	"dr_ws_together":       {En: "Through the proxy, TLS and the upgrade are one step", Zh: "經由代理時，TLS 與升級是同一步"},
	"dr_dns_not_needed":    {En: "No DNS lookup was needed", Zh: "不需要查詢 DNS"},
	"dr_dns_not_found":     {En: "%s doesn't resolve on this network. Check its DNS", Zh: "此網路查不到 %s。請檢查 DNS"},
	"dr_dns_failed":        {En: "This network's DNS didn't answer for %s (outbound UDP/53 may be blocked). Use a network or resolver that answers", Zh: "此網路的 DNS 沒有回應 %s（可能擋了對外 UDP/53）。請改用能解析的網路或 DNS"},
	"dr_network_unreachable": {
		En: "This network has no route to the relay over %s. QUIC needs outbound UDP 443; TCP and WebSocket need TCP 443",
		Zh: "此網路沒有經 %s 到中繼站的路由。QUIC 需要對外 UDP 443；TCP 與 WebSocket 需要 TCP 443",
	},
	"dr_connection_refused": {En: "The connection over %s was refused", Zh: "經 %s 的連線被拒絕"},
	"dr_connection_reset":   {En: "The connection over %s was cut before the handshake finished", Zh: "經 %s 的連線在交握完成前被中斷"},
	"dr_timeout":            {En: "No answer in time over %s: a firewall may drop the traffic", Zh: "經 %s 在時限內沒有回應：防火牆可能丟棄了流量"},
	"dr_proxy_failed":       {En: "The proxy %s didn't open a tunnel to the relay", Zh: "代理 %s 沒有開出到中繼站的通道"},
	"dr_ws_status": {
		En: "Got HTTP %s instead of a WebSocket upgrade. The relay asks for this computer's client certificate before any HTTP, so the answer came from a proxy or gateway in between that doesn't pass the certificate through",
		Zh: "收到 HTTP %s，不是 WebSocket 升級。中繼站在任何 HTTP 之前就要求這台電腦的用戶端憑證，所以這個回應來自中間的代理或閘道，它沒有把憑證轉送過去",
	},
	"dr_tls_untrusted": {
		En: "The certificate presented for %s didn't verify. A proxy that inspects TLS can't pass the client certificate on; use a network without TLS inspection",
		Zh: "%s 出示的憑證驗證失敗。會檢查 TLS 的代理無法轉送用戶端憑證；請改用沒有 TLS 檢查的網路",
	},
	"dr_tls_alert":   {En: "The TLS handshake was refused", Zh: "TLS 交握被拒絕"},
	"dr_client_cert": {En: "The relay didn't accept this computer's device key. Run: hsulab connect ssh setup", Zh: "中繼站不接受這台電腦的裝置金鑰。請執行：hsulab connect ssh setup"},
	"dr_inner_tls": {
		En: "Inside the tunnel the relay failed the pinned check or refused this device. Update hsulab; if it persists, something is posing as the relay",
		Zh: "通道內的中繼站沒有通過釘選檢查，或拒絕了這台裝置。請更新 hsulab；仍失敗就表示有東西冒充中繼站",
	},
	"dr_tunnel_untrusted": {
		En: "This computer doesn't trust the certificate of %s. Behind a TLS-inspecting proxy, add the proxy's CA to the system store",
		Zh: "這台電腦不信任 %s 的憑證。若在會檢查 TLS 的代理後面，請把代理的 CA 加入系統憑證庫",
	},
	"dr_alpn":           {En: "Something answered TLS that isn't the HsuLab relay", Zh: "回應 TLS 的不是 HsuLab 中繼站"},
	"dr_relay_hello":    {En: "The relay didn't admit this computer's session", Zh: "中繼站沒有接受這台電腦的連線"},
	"dr_failed":         {En: "Failed; see detail", Zh: "失敗；請看 detail"},
	"dr_local_route":    {En: "This computer: ssh goes to its own sshd", Zh: "目標就是這台電腦：ssh 直接連本機 sshd"},
	"dr_daemon_route":   {En: "hsulabd on this computer opened the tunnel", Zh: "由這台電腦的 hsulabd 開通道"},
	"dr_tunnel_timeout": {En: "The tunnel to %s didn't open in time. Check that it's online and hsulabd runs there", Zh: "到 %s 的通道沒有及時建立。請確認它在線且 hsulabd 正在執行"},
	"dr_not_ssh":        {En: "Something answered that isn't sshd", Zh: "回應的不是 sshd"},
	"dr_sshd_answered":  {En: "sshd answered (%s). doctor doesn't log in; to test the login run: ssh %s hostname", Zh: "sshd 有回應（%s）。doctor 不會登入；要測試登入請執行：ssh %s hostname"},
})
