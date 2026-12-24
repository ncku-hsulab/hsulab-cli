package cmdutil

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("cmdutil", i18n.Catalog{
	"canceled_no_change":      {En: "Canceled. Nothing changed.", Zh: "已取消，沒有變更"},
	"input_required":          {En: "%s is required", Zh: "需要輸入 %s"},
	"select_prompt":           {En: "Number (Enter for default): ", Zh: "請輸入號碼 (Enter 選擇預設): "},
	"select_out_of_range":     {En: "Enter a number from 1 to %d.", Zh: "請輸入 1 到 %d 之間的號碼。"},
	"yes_or_no":               {En: "Enter y or n.", Zh: "請輸入 y 或 n。"},
	"confirm_needs_yes":       {En: "Not confirmed: this needs --yes without a terminal (%s)", Zh: "沒有確認：沒有終端機時需加上 --yes（%s）"},
	"hint_needs_yes":          {En: "show the person what this does, and add --yes only after they agree", Zh: "先讓本人看過這個動作的內容，同意後再加上 --yes"},
	"more_pages":              {En: "Only the first page is shown; add --all for the rest.", Zh: "只列出第一頁，加上 --all 可列出全部。"},
	"no_website_api":          {En: "This Portal doesn't offer the website API.", Zh: "這個 Portal 沒有提供網站 API。"},
	"hint_no_website_api":     {En: "sign in again with `hsulab auth login` once the website API is deployed", Zh: "網站 API 上線後，請用 hsulab auth login 重新登入"},
	"session_ended":           {En: "The Portal ended this sign-in (revoked, expired or account disabled).", Zh: "Portal 已結束這次登入（已撤銷、過期或帳號停用）。"},
	"bad_env_token":           {En: "%s must be an API token (it starts with hsp_)", Zh: "%s 必須是 API 權杖（以 hsp_ 開頭）"},
	"hint_bad_env_token":      {En: "create one with hsulab token create, or in the Portal under 帳號 › API 權杖", Zh: "用 hsulab token create 建立，或在 Portal 的 帳號 › API 權杖 建立"},
	"env_token_rejected":      {En: "The Portal doesn't accept the API token in %s (revoked, expired or replaced)", Zh: "Portal 不接受 %s 裡的 API 權杖（已撤銷、過期或已換新）"},
	"hint_env_token_rejected": {En: "create a new one with hsulab token create, or check it in the Portal under 帳號 › API 權杖", Zh: "用 hsulab token create 建立新的，或到 Portal 的 帳號 › API 權杖 查看"},
	"session_required":        {En: "%s needs a signed-in session; %s holds an API token, which works only with the Portal API", Zh: "%s 需要登入的工作階段；%s 裡是 API 權杖，只能用在 Portal API"},
	"hint_session_required":   {En: "unset %s and run hsulab auth login", Zh: "取消設定 %s，再執行 hsulab auth login"},
	"what_website":            {En: "The website API", Zh: "網站 API"},
	"hint_login":              {En: "run `hsulab auth login`", Zh: "請執行 hsulab auth login"},
	"read_file":               {En: "Can't read %s: %v", Zh: "無法讀取 %s：%v"},
})
