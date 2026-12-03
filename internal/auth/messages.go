package auth

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

// msg holds the sign-in page the browser shows at the loopback callback.
var msg = i18n.Register("auth", i18n.Catalog{
	"page_signed_in":      {En: "Signed in to HsuLab CLI", Zh: "已登入 HsuLab CLI"},
	"page_signed_in_note": {En: "You can close this tab and return to the terminal.", Zh: "可以關閉這個分頁，回到終端機。"},
	"page_continue_note":  {En: "Next, add this computer to your signing devices.", Zh: "接著把這台電腦加入簽名裝置。"},
	"page_continue":       {En: "Continue", Zh: "繼續"},
	"page_denied":         {En: "Sign-in canceled", Zh: "已取消登入"},
	"page_denied_note":    {En: "The Portal declined this sign-in. You can close this tab.", Zh: "這次登入在 Portal 被拒絕了。可以關閉這個分頁。"},
	"page_failed":         {En: "Sign-in not finished", Zh: "登入未完成"},
	"page_failed_note":    {En: "In the terminal, run again: ", Zh: "請在終端機重新執行 "},
	"page_state_mismatch": {En: "This answer doesn't belong to the current sign-in.", Zh: "這個回應不屬於目前的登入。"},
	"page_no_code":        {En: "The answer has no authorization code.", Zh: "回應中沒有授權碼。"},
})
