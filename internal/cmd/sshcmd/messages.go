package sshcmd

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("sshcmd", i18n.Catalog{
	"account_prompt": {
		En: "hsulab: the account %q doesn't exist on %s, and your access maps to it.\n" +
			"Creating it runs fixed operations on that machine: useradd (the account and its home\n" +
			"folder) and the group changes the account map lists. Undo later with:\n" +
			"  hsulab machine accounts remove %s %s\n" +
			"Create the account? [y/N] ",
		Zh: "hsulab：%q 帳號不在 %s 上，而你的存取權對應到它。\n" +
			"建立時會在那台機器執行固定操作：useradd（建立帳號與家目錄）\n" +
			"以及帳號對應表列出的群組變更。之後可以這樣復原：\n" +
			"  hsulab machine accounts remove %s %s\n" +
			"要建立這個帳號嗎？[y/N] ",
	},
	"account_declined":      {En: "Account %q wasn't created on %s", Zh: "%q 帳號沒有在 %s 建立"},
	"account_approve_here":  {En: "hsulab: approve creating account %q on %s here: %s", Zh: "hsulab：請在這裡核准建立 %q 帳號（%s）：%s"},
	"account_not_created":   {En: "Account %q on %s wasn't created", Zh: "%q 帳號沒有在 %s 建立"},
	"account_pending":       {En: "Account %q on %s is still being created; try the login again", Zh: "%q 帳號仍在 %s 上建立中，請再登入一次"},
	"use_ensure":            {En: "Use --ensure", Zh: "請加上 --ensure"},
	"port_22":               {En: "HsuLab machines serve SSH on port 22", Zh: "HsuLab 機器的 SSH 在 22 埠"},
	"bad_host":              {En: "The host must be <machine>.ssh.hsulab.internal", Zh: "主機必須是 <機器>.ssh.hsulab.internal"},
	"host_keys_not_updated": {En: "hsulab ssh: host keys not updated: %v", Zh: "hsulab ssh：主機金鑰沒有更新：%v"},
	"daemon_unavailable":    {En: "hsulabd isn't running and no direct path is set up", Zh: "hsulabd 沒有在執行，也沒有設定直連路徑"},
	"no_access":             {En: "No access to %s", Zh: "沒有 %s 的存取權"},
	"relay_unreachable":     {En: "Can't reach the HsuLab relay", Zh: "無法連到 HsuLab 中繼站"},
	"relay_refused":         {En: "The HsuLab relay didn't admit this computer", Zh: "HsuLab 中繼站拒絕了這台電腦"},
	"tunnel_refused":        {En: "The tunnel to %s was refused", Zh: "到 %s 的通道被拒絕"},
	"host_keys_unsigned":    {En: "Connect didn't return this machine's signed host keys", Zh: "Connect 沒有回傳這台機器已簽署的主機金鑰"},
})
