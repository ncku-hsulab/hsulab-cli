package user

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("user", i18n.Catalog{
	"no_account":            {En: "No account %q", Zh: "沒有 %q 這個帳號"},
	"col_username":          {En: "USERNAME", Zh: "使用者名稱"},
	"col_name":              {En: "NAME", Zh: "名稱"},
	"col_email":             {En: "EMAIL", Zh: "EMAIL"},
	"col_status":            {En: "STATUS", Zh: "狀態"},
	"col_roles":             {En: "ROLES", Zh: "角色"},
	"label_username":        {En: "Username", Zh: "使用者名稱"},
	"label_name":            {En: "Name", Zh: "名稱"},
	"label_email":           {En: "Email", Zh: "Email"},
	"label_status":          {En: "Status", Zh: "狀態"},
	"label_roles":           {En: "Roles", Zh: "角色"},
	"label_nas":             {En: "NAS access", Zh: "NAS 存取"},
	"bad_nas":               {En: "--nas must be none, member or admin", Zh: "--nas 必須是 none、member 或 admin"},
	"label_created":         {En: "Created", Zh: "已建立"},
	"label_invitation":      {En: "Invitation", Zh: "邀請"},
	"nothing_to_change":     {En: "Nothing to change; pass --role, --add-role, --remove-role or --nas", Zh: "沒有要變更的項目，請加上 --role、--add-role、--remove-role 或 --nas"},
	"confirm_disable":       {En: "Disable %s (%s)? Their sessions and app access end immediately.", Zh: "要停用 %s（%s）嗎？登入工作階段和 App 存取會立即結束。"},
	"label_invitation_sent": {En: "Invitation sent", Zh: "已寄出邀請"},
	"label_passkeys":        {En: "Passkeys", Zh: "Passkey"},
	"label_totp":            {En: "Authenticator app", Zh: "驗證器 App"},
	"label_recovery":        {En: "Recovery codes left", Zh: "剩餘復原碼"},
	"label_sessions":        {En: "Active sessions", Zh: "登入中的工作階段"},
	"label_identities":      {En: "Linked identities", Zh: "連結的身分"},
	"confirm_reset_mfa":     {En: "Reset MFA for %s? Their sessions end and they must enroll again.", Zh: "要重設 %s 的多重驗證嗎？登入會結束，需要重新設定。"},
	"label_mfa_reset":       {En: "MFA reset", Zh: "已重設多重驗證"},
})
