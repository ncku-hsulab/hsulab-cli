package sshcmd

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("sshcmd", i18n.Catalog{
	"account_prompt": {
		En: "hsulab: the account %q doesn't exist on %s, and your access maps to it.\n" +
			"Creating it runs fixed operations on that machine: useradd (the account and its home\n" +
			"folder) and the group changes the account map lists. Undo later with:\n" +
			"  hsulab connect machine accounts remove %s %s\n" +
			"Create the account? [y/N] ",
		Zh: "hsulab：%q 帳號不在 %s 上，而你的存取權對應到它。\n" +
			"建立時會在那台機器執行固定操作：useradd（建立帳號與家目錄）\n" +
			"以及帳號對應表列出的群組變更。之後可以這樣復原：\n" +
			"  hsulab connect machine accounts remove %s %s\n" +
			"要建立這個帳號嗎？[y/N] ",
	},
	"account_declined":       {En: "Account %q wasn't created on %s", Zh: "%q 帳號沒有在 %s 建立"},
	"account_approve_here":   {En: "hsulab: approve creating account %q on %s here: %s", Zh: "hsulab：請在這裡核准建立 %q 帳號（%s）：%s"},
	"account_not_created":    {En: "Account %q on %s wasn't created", Zh: "%q 帳號沒有在 %s 建立"},
	"account_pending":        {En: "Account %q on %s is still being created; try the login again", Zh: "%q 帳號仍在 %s 上建立中，請再登入一次"},
	"use_ensure":             {En: "Use --ensure", Zh: "請加上 --ensure"},
	"port_22":                {En: "HsuLab machines serve SSH on port 22", Zh: "HsuLab 機器的 SSH 在 22 埠"},
	"bad_host":               {En: "The host must be <machine>.ssh.hsulab.internal", Zh: "主機必須是 <機器>.ssh.hsulab.internal"},
	"host_keys_not_updated":  {En: "hsulab connect ssh: host keys not updated: %v", Zh: "hsulab connect ssh：主機金鑰沒有更新：%v"},
	"daemon_offline":         {En: "hsulabd on this computer isn't connected to HsuLab Connect. Check: hsulab daemon status", Zh: "這台電腦的 hsulabd 沒有連上 HsuLab Connect。請檢查：hsulab daemon status"},
	"daemon_machine_unknown": {En: "hsulabd on this computer doesn't know %s yet. Run: hsulab connect sync", Zh: "這台電腦的 hsulabd 還不知道 %s。請執行：hsulab connect sync"},
	"daemon_unavailable":     {En: "hsulabd isn't running and no direct path is set up", Zh: "hsulabd 沒有在執行，也沒有設定直連路徑"},
	"no_access":              {En: "No access to %s", Zh: "沒有 %s 的存取權"},
	"relay_unreachable":      {En: "Can't reach the HsuLab relay", Zh: "無法連到 HsuLab 中繼站"},
	"relay_refused":          {En: "The HsuLab relay didn't admit this computer", Zh: "HsuLab 中繼站拒絕了這台電腦"},
	"port_owner_only":        {En: "Any-port access is only for the machine's owner", Zh: "只有機器擁有者可以開放任意連接埠"},
	"tunnel_refused":         {En: "The tunnel to %s was refused", Zh: "到 %s 的通道被拒絕"},
	"f_config":               {En: "SSH config", Zh: "SSH 設定"},
	"f_key":                  {En: "Key", Zh: "金鑰"},
	"block_present":          {En: "set up", Zh: "已設定"},
	"block_outdated":         {En: "out of date; run hsulab connect ssh setup", Zh: "已過期，請執行 hsulab connect ssh setup"},
	"old_command_migrated":   {En: "hsulab: SSH config updated to the new hsulab connect commands; connect again", Zh: "hsulab：SSH 設定已改用新版 hsulab connect 指令，請再連一次"},
	"old_command_setup":      {En: "hsulab: run hsulab connect ssh setup", Zh: "hsulab：請執行 hsulab connect ssh setup"},
	"block_absent":           {En: "not set up; run hsulab connect ssh setup", Zh: "尚未設定，請執行 hsulab connect ssh setup"},
	"key_present":            {En: "present", Zh: "已建立"},
	"key_absent":             {En: "not created yet", Zh: "尚未建立"},
	"ready":                  {En: "ready: ssh %s", Zh: "可以連線：ssh %s"},

	// Preflight: one line each, what is wrong and what to do, and where.
	"pf_signed_out":             {En: "You're not signed in to HsuLab. Run: hsulab auth login", Zh: "尚未登入 HsuLab。請執行：hsulab auth login"},
	"pf_no_machine":             {En: "No machine named %s is shared with you. See your machines: hsulab connect machine list", Zh: "沒有名為 %s 且分享給你的機器。查看你的機器：hsulab connect machine list"},
	"pf_rate_limited":           {En: "HsuLab Connect is busy; try again in a minute", Zh: "HsuLab Connect 忙碌中，請過一分鐘再試"},
	"pf_connect_unreachable":    {En: "Can't reach HsuLab Connect; check this computer's network", Zh: "無法連到 HsuLab Connect，請檢查這台電腦的網路"},
	"pf_disabled":               {En: "%s is disabled by a HsuLab administrator", Zh: "%s 已被 HsuLab 管理員停用"},
	"pf_no_ssh_access":          {En: "You don't have SSH access to %s. Ask its owner, or request it on the Portal: %s", Zh: "你沒有 %s 的 SSH 權限。請找擁有者，或在入口網站申請：%s"},
	"pf_ssh_off_owner":          {En: "SSH is off for %s. Turn on 透過 Connect 使用 SSH: %s", Zh: "%s 的 SSH 已關閉。請開啟「透過 Connect 使用 SSH」：%s"},
	"pf_ssh_off":                {En: "SSH is off for %s. Ask its owner to turn it on", Zh: "%s 的 SSH 已關閉，請找擁有者開啟"},
	"pf_offline":                {En: "%s is offline. Check that it's on and that hsulabd runs there (hsulab daemon status)", Zh: "%s 離線中。請確認它已開機，並在那台執行 hsulab daemon status 確認 hsulabd 在執行"},
	"pf_host_keys_bad":          {En: "%s's host keys don't verify against its machine key, so ssh won't trust it. Tell the machine's owner", Zh: "%s 的主機金鑰無法用機器金鑰驗證，因此 ssh 不會信任它。請告知機器擁有者"},
	"pf_host_keys_pending_self": {En: "This computer's sshd runs, but hsulabd hasn't published its host keys yet. Restart hsulabd: %s", Zh: "這台電腦的 sshd 已在執行，但 hsulabd 還沒發布主機金鑰。請重新啟動 hsulabd：%s"},
	"pf_remote_login_off_here":  {En: "Remote Login is off on this Mac. Turn it on: System Settings › General › Sharing › Remote Login", Zh: "這台 Mac 的「遠端登入」沒有開啟。請到：系統設定 › 一般 › 共享 › 遠端登入"},
	"pf_remote_login_off":       {En: "%s has no SSH host keys yet. On that Mac, turn on System Settings › General › Sharing › Remote Login", Zh: "%s 還沒有 SSH 主機金鑰。請在那台 Mac 開啟：系統設定 › 一般 › 共享 › 遠端登入"},
	"pf_sshd_off_here":          {En: "sshd isn't running on this computer. Start it: sudo systemctl enable --now ssh (sshd on Fedora and RHEL)", Zh: "這台電腦的 sshd 沒有在執行。請啟動：sudo systemctl enable --now ssh（Fedora、RHEL 為 sshd）"},
	"pf_sshd_off":               {En: "%s has no SSH host keys yet, so sshd likely isn't running there. On it, run: sudo systemctl enable --now ssh (sshd on Fedora and RHEL)", Zh: "%s 還沒有 SSH 主機金鑰，sshd 可能沒有在執行。請在那台執行：sudo systemctl enable --now ssh（Fedora、RHEL 為 sshd）"},
	"pf_sshd_off_windows_here":  {En: "OpenSSH Server isn't running on this computer. Start it: Settings › System › Optional features › OpenSSH Server", Zh: "這台電腦的 OpenSSH 伺服器沒有在執行。請到：設定 › 系統 › 選用功能 › OpenSSH 伺服器"},
	"pf_sshd_off_windows":       {En: "%s has no SSH host keys yet. On it, install and start OpenSSH Server (Settings › System › Optional features)", Zh: "%s 還沒有 SSH 主機金鑰。請在那台安裝並啟動 OpenSSH 伺服器（設定 › 系統 › 選用功能）"},
	"pf_cert_valid":             {En: "HsuLab certificate valid until %s; renewed automatically", Zh: "HsuLab 憑證有效至 %s，會自動更新"},
	"pf_cert_off_owner":         {En: "Portal certificates are off for %s, so ssh uses your own keys. Turn on 入口憑證登入: %s", Zh: "%s 沒有開啟入口憑證登入，ssh 會改用你自己的金鑰。開啟「入口憑證登入」：%s"},
	"pf_cert_off":               {En: "Portal certificates are off for %s, so ssh uses your own keys", Zh: "%s 沒有開啟入口憑證登入，ssh 會改用你自己的金鑰"},
	"pf_no_account_owner":       {En: "No account on %s is mapped to you yet, so you can't log in with a HsuLab certificate. Map one under 帳號對應: %s", Zh: "%s 上還沒有對應給你的帳號，無法用 HsuLab 憑證登入。請在「帳號對應」設定：%s"},
	"pf_no_account":             {En: "No account on %s is mapped to you yet. Ask its owner to map one for you", Zh: "%s 上還沒有對應給你的帳號，請找擁有者設定"},
	"pf_cert_missing":           {En: "No HsuLab certificate yet; ssh gets one when it connects", Zh: "還沒有 HsuLab 憑證，ssh 連線時會自動取得"},
	"pf_cert_refused":           {En: "HsuLab Connect didn't issue a certificate for %s", Zh: "HsuLab Connect 沒有發出 %s 的憑證"},
	"pf_login_as":               {En: "logs in as %s", Zh: "以 %s 登入"},
	"admin_forward_off":         {En: "%s's owner hasn't let administrators reach its services", Zh: "%s 的擁有者沒有允許管理員連到已發布服務"},
	"service_not_published":     {En: "%s is not a service %s publishes", Zh: "%s 不是 %s 發布的服務"},
	"service_not_tcp":           {En: "%s is not a TCP service", Zh: "%s 不是 TCP 服務"},
	"pf_account_not_granted":    {En: "%s doesn't let you log in as %s", Zh: "%s 不允許你用 %s 登入"},
	"pf_wrong_account":          {En: "ssh asks for %s, but %s lets you in as %s. Use: ssh %s", Zh: "ssh 用 %s 登入，但 %s 只允許你用 %s。請改用：ssh %s"},
	"pf_account_missing_here":   {En: "There's no account %s on this computer. Log in as one that exists: ssh <account>@<host>", Zh: "這台電腦沒有 %s 帳號。請用存在的帳號：ssh <帳號>@<主機>"},
	"pf_sshd_stopped":           {En: "sshd isn't running on %s. On it, run: sudo systemctl enable --now ssh (sshd on Fedora and RHEL)", Zh: "%s 的 sshd 沒有在執行。請在那台執行：sudo systemctl enable --now ssh（Fedora、RHEL 為 sshd）"},
	"pf_remote_login_stopped":   {En: "Remote Login is off on %s. On that Mac, turn on System Settings › General › Sharing › Remote Login", Zh: "%s 的「遠端登入」沒有開啟。請在那台 Mac 開啟：系統設定 › 一般 › 共享 › 遠端登入"},
	"pf_sshd_stopped_windows":   {En: "OpenSSH Server isn't running on %s. On it, start it: Settings › System › Optional features › OpenSSH Server", Zh: "%s 的 OpenSSH 伺服器沒有在執行。請在那台啟動：設定 › 系統 › 選用功能 › OpenSSH 伺服器"},
	"pf_account_missing_owner":  {En: "%s has no account %s. Create it there, or map an existing account under 帳號對應: %s", Zh: "%s 上沒有 %s 這個帳號。請在那台建立，或在「帳號對應」改用現有帳號：%s"},
	"pf_account_missing":        {En: "%s has no account %s. Ask its owner to create it or map another account for you", Zh: "%s 上沒有 %s 這個帳號，請找擁有者建立或改對應其他帳號"},
	"pf_account_system_owner":   {En: "%s is a system account on %s, so it can't be your login. Map another account under 帳號對應: %s", Zh: "%s 是 %s 上的系統帳號，不能作為登入帳號。請在「帳號對應」改用其他帳號：%s"},
	"pf_account_system":         {En: "%s is a system account on %s, so it can't be your login. Ask its owner to map another account for you", Zh: "%s 是 %s 上的系統帳號，不能作為登入帳號，請找擁有者改對應其他帳號"},
	"pf_sshd_no_answer":         {En: "The tunnel to %s opened, but its sshd didn't answer", Zh: "到 %s 的通道已建立，但那台的 sshd 沒有回應"},
	"pf_device_not_ready":       {En: "This computer can't open HsuLab tunnels yet. Run: hsulab connect ssh setup", Zh: "這台電腦還不能建立 HsuLab 通道。請執行：hsulab connect ssh setup"},
	"pf_daemon_refused":         {En: "hsulabd couldn't open the tunnel to %s", Zh: "hsulabd 無法建立到 %s 的通道"},
	"bad_machine_arg":           {En: "%q isn't a machine name", Zh: "%q 不是機器名稱"},
	"host_keys_unsigned":        {En: "Connect didn't return this machine's signed host keys", Zh: "Connect 沒有回傳這台機器已簽署的主機金鑰"},
})
