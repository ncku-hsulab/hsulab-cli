package apicmd

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("apicmd", i18n.Catalog{
	"path_not_url":      {En: "Give a path on the API, not a full URL", Zh: "請填 API 上的路徑，不要填完整網址"},
	"key_value":         {En: "%s %q must be key=value", Zh: "%s %q 必須是 key=value"},
	"input_with_fields": {En: "--input can't be combined with fields", Zh: "--input 不能和欄位一起使用"},
	"http_status":       {En: "%s %s returned HTTP %d (%s)", Zh: "%s %s 回應 HTTP %d（%s）"},
	"field_read":        {En: "-F %s: %v", Zh: "-F %s：%v"},
	"bad_field_name":    {En: "Invalid field name %q", Zh: "欄位名稱 %q 不正確"},
})
