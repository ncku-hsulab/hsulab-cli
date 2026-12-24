package app

import (
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

var msg = i18n.Register("app", i18n.Catalog{
	"error_line": {En: "error: %s", Zh: "錯誤：%s"},
	"hint_line":  {En: "hint: %s", Zh: "提示：%s"},

	"unknown_subcommand": {En: "unknown command %q for %q; nothing was run", Zh: "沒有 %q 這個指令（在 %q 底下），沒有執行任何動作"},
	"hint_did_you_mean":  {En: "did you mean %s?", Zh: "是不是要用 %s？"},
	"hint_see_help":      {En: "see its commands: `%s --help`", Zh: "查看可用的指令：`%s --help`"},
	"hint_usage":         {En: "usage: %s; examples: `%s --help`", Zh: "用法：%s；範例：`%s --help`"},

	// The shared errors in package clierr, which is below i18n's users and keeps English defaults.
	"not_logged_in":      {En: "Not signed in.", Zh: "尚未登入。"},
	"hint_not_logged_in": {En: "run `hsulab auth login` (--device on a computer without a browser)", Zh: "請執行 hsulab auth login（沒有瀏覽器的電腦加上 --device）"},
	"canceled":           {En: "Canceled.", Zh: "已取消。"},
})

// localizeShared replaces the English defaults of clierr's shared errors with the user's
// language. The shared values are not modified.
func localizeShared(e *clierr.Error) *clierr.Error {
	switch {
	case e.Code == clierr.ErrNotLoggedIn.Code && e.Message == clierr.ErrNotLoggedIn.Message:
		c := *e
		c.Message, c.Hint = msg.T("not_logged_in"), msg.T("hint_not_logged_in")
		return &c
	case e.Code == clierr.ErrCanceled.Code && e.Message == clierr.ErrCanceled.Message:
		c := *e
		c.Message = msg.T("canceled")
		return &c
	}
	return e
}
