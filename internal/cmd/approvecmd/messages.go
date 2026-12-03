package approvecmd

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("approvecmd", i18n.Catalog{
	"none":              {En: "No requests are waiting for approval.", Zh: "沒有等待核准的請求。"},
	"not_found":         {En: "No open request starts with %q", Zh: "找不到以 %q 開頭的請求"},
	"not_pending":       {En: "This request is %s", Zh: "這個請求的狀態是 %s"},
	"denied":            {En: "Refused. Nothing was signed.", Zh: "已拒絕，沒有簽署任何內容。"},
	"payload_malformed": {En: "The request's content is malformed; not signing", Zh: "請求內容格式不正確，拒絕簽署"},
	"summary":           {En: "From: %s\nChange: %s\nSix words: %s", Zh: "來自: %s\n變更: %s\n六個字: %s"},
	"question":          {En: "Do the words match the screen that asked? Sign it?", Zh: "六個字和提出請求的畫面一樣嗎？要簽署嗎？"},
	"approved":          {En: "Signed. %s applies it now.", Zh: "已簽署，%s 會接著套用。"},
	"policy_line":       {En: "%s policy version %d (%d grants, %d with SSH)", Zh: "%s 的政策第 %d 版（%d 項存取，其中 %d 項含 SSH）"},
})
