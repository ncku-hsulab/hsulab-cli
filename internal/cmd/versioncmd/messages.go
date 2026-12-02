package versioncmd

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("versioncmd", i18n.Catalog{
	"label_version":  {En: "Version", Zh: "版本"},
	"label_commit":   {En: "Commit", Zh: "Commit"},
	"label_built":    {En: "Built", Zh: "建置時間"},
	"label_platform": {En: "Platform", Zh: "平台"},
})
