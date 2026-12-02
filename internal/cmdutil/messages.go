package cmdutil

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("cmdutil", i18n.Catalog{
	"canceled_no_change":  {En: "Canceled. Nothing changed.", Zh: "已取消，沒有變更"},
	"input_required":      {En: "%s is required", Zh: "需要輸入 %s"},
	"select_prompt":       {En: "Number (Enter for default): ", Zh: "請輸入號碼 (Enter 選擇預設): "},
	"select_out_of_range": {En: "Enter a number from 1 to %d.", Zh: "請輸入 1 到 %d 之間的號碼。"},
	"yes_or_no":           {En: "Enter y or n.", Zh: "請輸入 y 或 n。"},
	"confirm_needs_yes":   {En: "Not confirmed: pass --yes to continue (%s)", Zh: "沒有確認：加上 --yes 才會繼續（%s）"},
	"no_website_api":      {En: "This Portal doesn't offer the website API.", Zh: "這個 Portal 沒有提供網站 API。"},
	"hint_no_website_api": {En: "sign in again with `hsulab auth login` once the website API is deployed", Zh: "網站 API 上線後，請用 hsulab auth login 重新登入"},
	"session_ended":       {En: "The Portal ended this sign-in (revoked, expired or account disabled).", Zh: "Portal 已結束這次登入（已撤銷、過期或帳號停用）。"},
	"hint_login":          {En: "run `hsulab auth login`", Zh: "請執行 hsulab auth login"},
	"read_file":           {En: "Can't read %s: %v", Zh: "無法讀取 %s：%v"},
})
