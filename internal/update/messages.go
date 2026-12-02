package update

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("update", i18n.Catalog{
	"download_status":     {En: "Couldn't download %s (HTTP %d)", Zh: "下載 %s 失敗（HTTP %d）"},
	"download_failed":     {En: "Couldn't download %s from GitHub (%s, %d tries). Run hsulab update again when you're online; the installed version is unchanged.", Zh: "從 GitHub 下載 %s 失敗（%s，已嘗試 %d 次）。網路恢復後再執行 hsulab update；目前版本不受影響。"},
	"too_large":           {En: "%s is larger than expected; not installed", Zh: "%s 比預期大，已拒絕安裝"},
	"reason_truncated":    {En: "download cut off", Zh: "下載中途被截斷"},
	"reason_network":      {En: "network error", Zh: "網路連線失敗"},
	"release_info":        {En: "release info", Zh: "版本資訊"},
	"no_release":          {En: "No release is published on GitHub yet", Zh: "GitHub 上還沒有已發布的版本"},
	"release_info_failed": {En: "Couldn't read the release info: %w", Zh: "讀取版本資訊失敗：%w"},
	"tag_not_version":     {En: "The latest release tag %q is not a version", Zh: "最新版本的標籤 %q 不是版本號"},
})
