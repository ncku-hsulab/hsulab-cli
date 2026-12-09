package api

import "github.com/ncku-hsulab/hsulab-cli/internal/i18n"

var msg = i18n.Register("api", i18n.Catalog{
	"service_Portal":             {En: "the Portal", Zh: "Portal"},
	"service_website":            {En: "the website", Zh: "網站"},
	"unreachable":                {En: "Can't reach %s: %v", Zh: "無法連到%s：%v"},
	"refused":                    {En: "The request was refused by %s (%s).", Zh: "%s拒絕了這個請求（%s）。"},
	"more_problems":              {En: "%d more", Zh: "另有 %d 項"},
	"hint_login":                 {En: "run `hsulab auth login`", Zh: "請執行 hsulab auth login"},
	"api_token_not_allowed":      {En: "An API token can't do this; it needs a signed-in session", Zh: "API 權杖不能做這件事，需要登入的工作階段"},
	"hint_api_token_not_allowed": {En: "unset HSULAB_TOKEN and run hsulab auth login", Zh: "取消設定 HSULAB_TOKEN，再執行 hsulab auth login"},
	"insufficient_scope":         {En: "The API token lacks the %s scope", Zh: "API 權杖沒有 %s 權限"},
	"hint_insufficient_scope":    {En: "create a token that includes it: hsulab token create --scope %s …", Zh: "建立包含這項權限的權杖：hsulab token create --scope %s …"},
	"automation_no_api_tokens":   {En: "Automation accounts can't have API tokens", Zh: "自動化帳號不能建立 API 權杖"},
	"hint_recent_login":          {En: "this needs a sign-in from the last 5 minutes: run `hsulab auth verify`, then retry", Zh: "這個操作需要 5 分鐘內的登入：先執行 hsulab auth verify 再重試"},
	"hint_conflict":              {En: "read the object again and retry with its current version", Zh: "請重新讀取後，以最新版本再試一次"},
	"hint_retry_after":           {En: "retry after %ss", Zh: "請 %s 秒後再試"},
	"hint_admin_roster":          {En: "change administrators on the Portal's members page: %s", Zh: "請到 Portal 的成員頁變更管理員：%s"},
	"admin_roster_required":      {En: "Administrator rights are set in the Portal's signed administrator roster, not from the command line.", Zh: "管理員權限由 Portal 簽署的管理員名冊決定，不能用命令列變更。"},
	"hint_retry_after_n":         {En: "retry after %ds", Zh: "請 %d 秒後再試"},

	// Codes the servers send without a message.
	"code_invalid_request":   {En: "The request is not valid.", Zh: "請求的內容不正確。"},
	"code_forbidden":         {En: "You don't have permission to do this.", Zh: "你沒有權限執行這個操作。"},
	"code_not_found":         {En: "Not found.", Zh: "找不到這個項目。"},
	"code_unauthorized":      {En: "Your sign-in has ended.", Zh: "登入已失效。"},
	"code_invalid_token":     {En: "Your sign-in has ended.", Zh: "登入已失效。"},
	"code_rate_limited":      {En: "Too many requests.", Zh: "請求太頻繁。"},
	"code_conflict":          {En: "Someone changed this in the meantime.", Zh: "這個項目剛被其他人修改。"},
	"code_payload_too_large": {En: "The request is too large.", Zh: "請求的內容太大。"},
	"code_body_too_large":    {En: "The request is too large.", Zh: "請求的內容太大。"},
	"code_unavailable":       {En: "The service is unavailable right now.", Zh: "服務暫時無法使用。"},
	"code_invalid_hostname":  {En: "That hostname isn't valid.", Zh: "這個主機名稱不正確。"},
	"code_reserved_hostname": {En: "That hostname is reserved.", Zh: "這個主機名稱已保留，不能使用。"},
	"code_hostname_exists":   {En: "That hostname is already in use.", Zh: "這個主機名稱已被使用。"},
	"code_invalid_target":    {En: "The upstream target isn't valid.", Zh: "轉送目標不正確。"},
	"code_not_ip":            {En: "The upstream must be an IP address.", Zh: "轉送目標必須是 IP 位址。"},
	"code_blocked_target":    {En: "That upstream address is blocked.", Zh: "這個轉送位址已被封鎖。"},
	"code_network_not_approved": {
		En: "That upstream isn't in an approved network.",
		Zh: "轉送目標不在核准的網段內。",
	},
	"code_service_not_public":       {En: "That machine service isn't shared for routes.", Zh: "這個機器服務沒有開放給路由使用。"},
	"code_machine_owner_required":   {En: "Only the machine's owner can route to it.", Zh: "只有機器擁有者能建立指向它的路由。"},
	"code_invalid_source_allowlist": {En: "The allowed source list isn't valid.", Zh: "允許來源清單不正確。"},
	"code_unknown_role":             {En: "That role doesn't exist.", Zh: "沒有這個角色。"},
	"code_roles_required":           {En: "Choose at least one role.", Zh: "請至少選擇一個角色。"},
	"code_invalid_rule":             {En: "A path rule isn't valid.", Zh: "路徑規則不正確。"},
	"code_duplicate_rule":           {En: "Two path rules are the same.", Zh: "有重複的路徑規則。"},
	"code_invalid_token_header":     {En: "The token header name isn't valid.", Zh: "Token 標頭名稱不正確。"},
	"code_route_revision_conflict":  {En: "Someone changed this route in the meantime.", Zh: "這條路由剛被其他人修改。"},
	"code_duplicate_slug":           {En: "That slug is already in use.", Zh: "這個網址代稱已被使用。"},
	"code_zone_admin_only":          {En: "Only administrators put a route in lab or infra.", Zh: "只有管理員能把路由放在 lab 或 infra。"},
	"code_zone_unavailable":         {En: "This Portal has no domain for that zone.", Zh: "這個 Portal 沒有這個歸屬的網域。"},
	"code_zone_needs_owner":         {En: "A member route needs a person as the app's owner.", Zh: "成員的路由需要由一個人擔任應用的負責人。"},
	"code_infra_needs_sign_in":      {En: "Infrastructure routes always require sign-in.", Zh: "基礎設施路由一定要登入。"},
	"code_unknown_icon":             {En: "There is no 圖示庫 icon with that name.", Zh: "圖示庫沒有這個名稱的圖示。"},
	"code_invalid_color":            {En: "That color isn't valid here.", Zh: "這個顏色不能用在這裡。"},
	"code_unsupported_icon":         {En: "Icons are PNG, JPEG or WebP images, not animated.", Zh: "圖示只接受 PNG、JPEG 或 WebP，且不能是動畫。"},
	"code_invalid_icon":             {En: "That image can't be read.", Zh: "無法讀取這張圖片。"},
	"code_icon_too_large":           {En: "Icons are at most 2 MiB.", Zh: "圖示最大 2 MiB。"},
	"code_icon_version_conflict":    {En: "Someone changed this icon in the meantime.", Zh: "這個圖示剛被其他人修改。"},
})

// describeCode is a short sentence for an error code the server sent without a message, or "".
func describeCode(code string) string {
	key := "code_" + code
	if _, ok := msg[key]; !ok {
		return ""
	}
	return msg.T(key)
}

// serviceName names the API in a sentence.
func serviceName(service string) string {
	if _, ok := msg["service_"+service]; ok {
		return msg.T("service_" + service)
	}
	return service
}
