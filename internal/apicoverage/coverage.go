// Package apicoverage records which CLI commands call each website and Portal API operation, and
// why the operations without a command have none. The test in this package checks it against the
// vendored contracts (internal/api/site/openapi.json, internal/api/portal/openapi.json) and the
// real command tree, so a new server operation cannot go unnoticed. gendocs publishes the same
// data in docs/commands/manifest.json.
//
// Keys are "METHOD /path" exactly as in the contract (method upper case, path template as written).
// The generic `hsulab api` command never counts as coverage.
package apicoverage

import (
	"sort"
	"strings"
)

// Site maps website API operations to the commands that call them.
var Site = map[string][]string{
	"GET /api/v1/content":                             {"hsulab site content list"},
	"POST /api/v1/content":                            {"hsulab site content create"},
	"POST /api/v1/content/preview":                    {"hsulab site content preview"},
	"GET /api/v1/content/{kind}/{id}":                 {"hsulab site content get", "hsulab site content update", "hsulab site content publish", "hsulab site content publish-update", "hsulab site content discard", "hsulab site content unpublish", "hsulab site content translate"},
	"POST /api/v1/content/{kind}/{id}/publish-update": {"hsulab site content publish-update", "hsulab site content update"},
	"POST /api/v1/content/{kind}/{id}/discard":        {"hsulab site content discard"},
	"PATCH /api/v1/content/{kind}/{id}":               {"hsulab site content update"},
	"POST /api/v1/content/{kind}/{id}/publish":        {"hsulab site content publish"},
	"POST /api/v1/content/{kind}/{id}/unpublish":      {"hsulab site content unpublish"},
	"POST /api/v1/content/{kind}/{id}/translate":      {"hsulab site content translate"},
	"GET /api/v1/content/{kind}/{id}/deletion":        {"hsulab site content delete"},
	"POST /api/v1/content/{kind}/{id}/delete":         {"hsulab site content delete"},
	"GET /api/v1/post-options":                        {"hsulab site taxonomy options"},
	"POST /api/v1/taxonomy":                           {"hsulab site taxonomy change"},
	"GET /api/v1/publications":                        {"hsulab site publication list"},
	"POST /api/v1/publications":                       {"hsulab site publication create"},
	"GET /api/v1/publications/members":                {"hsulab site publication members"},
	"GET /api/v1/publications/doi":                    {"hsulab site publication doi"},
	"GET /api/v1/publications/{id}":                   {"hsulab site publication get", "hsulab site publication update", "hsulab site publication publish", "hsulab site publication unpublish", "hsulab site publication showcase", "hsulab site publication confirm-doi", "hsulab site publication link-author"},
	"PATCH /api/v1/publications/{id}":                 {"hsulab site publication update"},
	"POST /api/v1/publications/{id}/publish":          {"hsulab site publication publish"},
	"POST /api/v1/publications/{id}/unpublish":        {"hsulab site publication unpublish"},
	"POST /api/v1/publications/{id}/showcase":         {"hsulab site publication showcase"},
	"GET /api/v1/publications/{id}/deletion":          {"hsulab site publication delete"},
	"POST /api/v1/publications/{id}/delete":           {"hsulab site publication delete"},
	"POST /api/v1/publications/{id}/author-links":     {"hsulab site publication link-author"},
	"POST /api/v1/publications/{id}/doi-confirm":      {"hsulab site publication confirm-doi"},
	"POST /api/v1/media":                              {"hsulab site media upload", "hsulab site content create", "hsulab site content update", "hsulab site publication create", "hsulab site publication update", "hsulab site profile update"},
	"GET /api/v1/profile":                             {"hsulab site profile get", "hsulab site profile update"},
	"PATCH /api/v1/profile":                           {"hsulab site profile update"},
	"POST /api/v1/profile/photos/{kind}":              {"hsulab site profile photo set"},
	"POST /api/v1/profile/photos/{kind}/remove":       {"hsulab site profile photo remove"},
	"GET /api/v1/rich-text/schema":                    {"hsulab site schema"},
	"POST /api/v1/rich-text/validate":                 {"hsulab site validate", "hsulab site profile validate", "hsulab site profile update"},
}

// SiteExceptions are website operations deliberately without a command.
var SiteExceptions = []Exception{
	{"GET /api/v1/openapi.json", "contract document: read by tools/sync-contracts.sh"},
	{"POST /api/v1/publications/preview", "not yet in CLI: server-side publication preview"},
	{"POST /api/v1/publications/{id}/author-claims", "not yet in CLI: byline claims are requested and decided in the website's publication editor"},
}

// Portal maps Portal API operations (the trimmed CLI subset of the Portal's public OpenAPI
// document) to the commands that call them.
var Portal = map[string][]string{
	"GET /api/v1/cli/config":                                                   {"hsulab auth login"},
	"GET /api/v1/me":                                                           {"hsulab auth login", "hsulab auth verify", "hsulab auth status"},
	"GET /api/v1/me/machine-accounts/{machineId}":                              {"hsulab connect smb setup"},
	"GET /api/v1/me/passkeys":                                                  {"hsulab device link"},
	"POST /api/v1/me/connect-token":                                            {"hsulab connect machine list", "hsulab approve", "hsulab device link", "hsulab connect ssh proxy"},
	"GET /api/v1/admin/app-routes":                                             {"hsulab route list", "hsulab route get", "hsulab route network list", "hsulab service"},
	"POST /api/v1/admin/app-routes":                                            {"hsulab service"},
	"PATCH /api/v1/admin/app-routes/{id}":                                      {"hsulab route update"},
	"POST /api/v1/admin/app-routes/{id}/delete":                                {"hsulab route delete", "hsulab service", "hsulab service stop"},
	"POST /api/v1/admin/app-routes/{id}/heartbeat":                             {"hsulab service"},
	"POST /api/v1/admin/app-routes/probe":                                      {"hsulab route probe", "hsulab service"},
	"GET /api/v1/admin/app-routes/probe/{id}":                                  {"hsulab route probe", "hsulab service"},
	"POST /api/v1/admin/app-routes/networks":                                   {"hsulab route network add"},
	"POST /api/v1/admin/app-routes/networks/{id}/delete":                       {"hsulab route network remove"},
	"POST /api/v1/admin/app-routes/{id}/sso":                                   {"hsulab route sso link"},
	"POST /api/v1/admin/app-routes/{id}/sso/unlink":                            {"hsulab route sso unlink"},
	"GET /api/v1/admin/app-routes/{id}/externals":                              {"hsulab route externals show", "hsulab route externals remove"},
	"POST /api/v1/admin/app-routes/{id}/externals/patterns":                    {"hsulab route externals allow", "hsulab route externals deny"},
	"POST /api/v1/admin/app-routes/{id}/externals/patterns/{patternId}/delete": {"hsulab route externals remove"},
	"GET /api/v1/admin/app-routes/{id}/guests":                                 {"hsulab route guests list", "hsulab route guests update", "hsulab route guests revoke", "hsulab route guests restore", "hsulab route guests sign-out", "hsulab route guests remove"},
	"POST /api/v1/admin/app-routes/{id}/guests":                                {"hsulab route guests add"},
	"PATCH /api/v1/admin/app-routes/{id}/guests/{grantId}":                     {"hsulab route guests update"},
	"POST /api/v1/admin/app-routes/{id}/guests/{grantId}/revoke":               {"hsulab route guests revoke"},
	"POST /api/v1/admin/app-routes/{id}/guests/{grantId}/restore":              {"hsulab route guests restore"},
	"POST /api/v1/admin/app-routes/{id}/guests/{grantId}/sessions/revoke":      {"hsulab route guests sign-out"},
	"POST /api/v1/admin/app-routes/{id}/guests/{grantId}/delete":               {"hsulab route guests remove"},
	"GET /api/v1/admin/app-routes/{id}/access-requests":                        {"hsulab route requests list", "hsulab route requests approve", "hsulab route requests decline"},
	"POST /api/v1/admin/app-routes/{id}/access-requests/{requestId}/approve":   {"hsulab route requests approve"},
	"POST /api/v1/admin/app-routes/{id}/access-requests/{requestId}/decline":   {"hsulab route requests decline"},
	"GET /api/v1/admin/apps":                                                   {"hsulab app list", "hsulab app get", "hsulab app update", "hsulab app enable", "hsulab app disable", "hsulab app delete", "hsulab app sso get"},
	"POST /api/v1/admin/apps":                                                  {"hsulab app create"},
	"PATCH /api/v1/admin/apps/{id}":                                            {"hsulab app update", "hsulab app owner set", "hsulab app order"},
	"POST /api/v1/admin/apps/{id}/enable":                                      {"hsulab app enable"},
	"POST /api/v1/admin/apps/{id}/disable":                                     {"hsulab app disable"},
	"GET /api/v1/admin/apps/{id}/deletion":                                     {"hsulab app delete"},
	"POST /api/v1/admin/apps/{id}/delete":                                      {"hsulab app delete"},
	"GET /api/v1/admin/apps/{id}/sso":                                          {"hsulab app sso get", "hsulab app sso set-oidc", "hsulab app sso set-saml", "hsulab app sso rotate", "hsulab app sso secret", "hsulab app sso revoke"},
	"PUT /api/v1/admin/apps/{id}/sso":                                          {"hsulab app sso set-oidc", "hsulab app sso set-saml"},
	"POST /api/v1/admin/apps/{id}/sso/rotate":                                  {"hsulab app sso rotate"},
	"POST /api/v1/admin/apps/{id}/sso/secret":                                  {"hsulab app sso secret"},
	"POST /api/v1/admin/apps/{id}/sso/revoke":                                  {"hsulab app sso revoke"},
	"GET /api/v1/admin/users":                                                  {"hsulab user list", "hsulab user get"},
	"POST /api/v1/admin/users":                                                 {"hsulab user create"},
	"GET /api/v1/admin/users/{id}":                                             {"hsulab user get", "hsulab user update", "hsulab user disable", "hsulab user enable", "hsulab user invite", "hsulab user security", "hsulab user reset-mfa"},
	"PATCH /api/v1/admin/users/{id}":                                           {"hsulab user update", "hsulab user disable", "hsulab user enable"},
	"POST /api/v1/admin/users/{id}/invitation":                                 {"hsulab user invite"},
	"GET /api/v1/admin/users/{id}/security":                                    {"hsulab user security"},
	"POST /api/v1/admin/users/{id}/mfa/reset":                                  {"hsulab user reset-mfa"},
	"GET /api/v1/admin/users/{id}/deletion":                                    {"hsulab user delete"},
	"POST /api/v1/admin/users/{id}/delete":                                     {"hsulab user delete"},
	// Apps: directory, owner, icon, links, order.
	"GET /api/v1/apps":                                        {"hsulab app list", "hsulab app favorite"},
	"POST /api/v1/apps/{id}/favorite":                         {"hsulab app favorite"},
	"GET /api/v1/admin/app-categories":                        {"hsulab app categories"},
	"PUT /api/v1/admin/apps/{id}/position":                    {"hsulab app order"},
	"GET /api/v1/me/api-tokens":                               {"hsulab token list", "hsulab token scopes", "hsulab token create", "hsulab token rotate", "hsulab token revoke-previous", "hsulab token revoke"},
	"POST /api/v1/me/api-tokens/{id}/revoke-previous":         {"hsulab token revoke-previous"},
	"POST /api/v1/me/api-tokens":                              {"hsulab token create"},
	"POST /api/v1/me/api-tokens/{id}/rotate":                  {"hsulab token rotate"},
	"POST /api/v1/me/api-tokens/{id}/revoke":                  {"hsulab token revoke"},
	"GET /api/v1/me/cli-sessions":                             {"hsulab connect machine handover"},
	"POST /api/v1/me/cli-sessions/{id}/revoke":                {"hsulab connect machine handover"},
	"PUT /api/v1/me/cli-sessions/{id}/scope":                  {"hsulab connect machine handover"},
	"GET /api/v1/admin/api-tokens":                            {"hsulab token list", "hsulab token revoke"},
	"POST /api/v1/admin/api-tokens/{id}/revoke":               {"hsulab token revoke"},
	"GET /api/v1/admin/roles":                                 {"hsulab role list", "hsulab role get", "hsulab role rename", "hsulab role members add", "hsulab role members remove", "hsulab role delete"},
	"POST /api/v1/admin/roles":                                {"hsulab role create"},
	"GET /api/v1/admin/roles/{id}":                            {"hsulab role get", "hsulab role members remove"},
	"PATCH /api/v1/admin/roles/{id}":                          {"hsulab role rename"},
	"POST /api/v1/admin/roles/{id}/members":                   {"hsulab role members add"},
	"DELETE /api/v1/admin/roles/{id}/members/{userId}":        {"hsulab role members remove"},
	"GET /api/v1/admin/roles/{id}/deletion":                   {"hsulab role delete"},
	"POST /api/v1/admin/roles/{id}/delete":                    {"hsulab role delete"},
	"POST /api/v1/cli/automation/challenge":                   {"hsulab auth login"},
	"GET /api/v1/admin/apps/{id}/owner-candidates":            {"hsulab app owner candidates", "hsulab app owner set"},
	"POST /api/v1/admin/apps/{id}/icon":                       {"hsulab app icon set"},
	"POST /api/v1/admin/apps/{id}/icon/remove":                {"hsulab app icon remove"},
	"POST /api/v1/admin/apps/{id}/icon/preset":                {"hsulab app icon set-preset"},
	"POST /api/v1/admin/apps/{id}/links/{linkId}/icon":        {"hsulab app links icon upload"},
	"POST /api/v1/admin/apps/{id}/links/{linkId}/icon/preset": {"hsulab app links icon set-preset"},
	"POST /api/v1/admin/apps/{id}/links/{linkId}/icon/remove": {"hsulab app links icon remove"},
	"GET /api/v1/admin/apps/{id}/links":                       {"hsulab app links list", "hsulab app links update", "hsulab app links remove", "hsulab app links order"},
	"POST /api/v1/admin/apps/{id}/links":                      {"hsulab app links add"},
	"PATCH /api/v1/admin/apps/{id}/links/{linkId}":            {"hsulab app links update"},
	"POST /api/v1/admin/apps/{id}/links/{linkId}/delete":      {"hsulab app links remove"},
	"PUT /api/v1/admin/apps/{id}/links/order":                 {"hsulab app links order"},
	// Access tokens: personal and administrator views.
	"GET /api/v1/me/access-tokens":                 {"hsulab app token list", "hsulab app token create", "hsulab app token revoke"},
	"POST /api/v1/me/access-tokens":                {"hsulab app token create"},
	"POST /api/v1/me/access-tokens/{id}/revoke":    {"hsulab app token revoke"},
	"GET /api/v1/admin/access-tokens":              {"hsulab app token list", "hsulab app token create", "hsulab app token update", "hsulab app token rotate", "hsulab app token revoke"},
	"POST /api/v1/admin/access-tokens":             {"hsulab app token create"},
	"PATCH /api/v1/admin/access-tokens/{id}":       {"hsulab app token update"},
	"POST /api/v1/admin/access-tokens/{id}/rotate": {"hsulab app token rotate"},
	"POST /api/v1/admin/access-tokens/{id}/revoke": {"hsulab app token revoke"},
	// Routes: history, checks, sessions, service tokens, externals settings, network impact.
	"GET /api/v1/admin/app-routes/{id}/history":                          {"hsulab route history"},
	"POST /api/v1/admin/app-routes/{id}/revert":                          {"hsulab route revert"},
	"POST /api/v1/admin/app-routes/{id}/access-preview":                  {"hsulab route check"},
	"POST /api/v1/admin/app-routes/{id}/sessions/revoke":                 {"hsulab route sign-out-all"},
	"GET /api/v1/admin/app-routes/{id}/service-tokens":                   {"hsulab route tokens list", "hsulab route tokens rotate", "hsulab route tokens revoke"},
	"POST /api/v1/admin/app-routes/{id}/service-tokens":                  {"hsulab route tokens create"},
	"POST /api/v1/admin/app-routes/{id}/service-tokens/{tokenId}/rotate": {"hsulab route tokens rotate"},
	"POST /api/v1/admin/app-routes/{id}/service-tokens/{tokenId}/revoke": {"hsulab route tokens revoke"},
	"PUT /api/v1/admin/app-routes/{id}/externals":                        {"hsulab route externals settings"},
	"GET /api/v1/admin/app-routes/networks/{id}/deletion":                {"hsulab route network remove"},
}

// PortalExceptions are Portal operations deliberately without a command. Everything a member or
// administrator does to apps has a command (2026-12-04 decision); what remains needs a browser,
// is account or user administration outside apps, or is called by apps and servers, not people.
var PortalExceptions = []Exception{
	// Browser-only ceremonies and browser state.
	{"* /api/v1/me/passkeys/*", "browser-only: Passkey creation and management is a WebAuthn ceremony"},
	{"* /api/v1/me/nas*", "browser-only: NAS password vault behind a Passkey"},
	{"* /api/v1/me/push-subscriptions*", "browser-only: Web Push subscriptions belong to a browser"},
	// Account settings kept in the Portal's web interface.
	{"* /api/v1/me/mfa*", "web-only: MFA enrolment (QR code, recovery codes)"},
	{"* /api/v1/me/sessions*", "web-only: browser session management"},
	{"* /api/v1/me/security/device-approval", "web-only: 用其他裝置核准登入 setting (account settings)"},
	{"* /api/v1/me/identities*", "web-only: linked identity providers (OAuth redirects)"},
	{"* /api/v1/me/email*", "web-only: account email change (confirmation link)"},
	{"POST /api/v1/me/username", "web-only: account username (2026-12-04 decision: account settings)"},
	{"* /api/v1/me/onboarding", "web-only: Portal onboarding state"},
	{"* /api/v1/me/directory-settings", "web-only: Portal directory display preference"},
	{"* /api/v1/me/notification-preferences", "web-only: Portal notification preferences"},
	{"GET /api/v1/me/notification-log", "web-only: 通知紀錄 (what was sent and how each channel ended) sits beside notification preferences; the CLI has no notification commands"},
	{"* /api/v1/me/tab-bar", "web-only: phone tab bar preference"},
	{"* /api/v1/me/app-consents*", "web-only: 已授權的應用 (OIDC sign-in consents a member gave) live in account settings beside sessions"},
	{"PUT /api/v1/me/sessions/{id}/sign-in-requests", "web-only: 接收登入請求 per device, set in 裝置與工作階段"},
	// Portal signin-ux (2026-12-06), not yet in a command: ending the old secret of other rotated tokens.
	{"POST /api/v1/me/access-tokens/{id}/rotate", "not yet in CLI: rotating an app access token as its member owner (pending, Portal signin-ux)"},
	{"POST /api/v1/me/access-tokens/{id}/revoke-previous", "not yet in CLI: pending, Portal signin-ux"},
	{"POST /api/v1/admin/access-tokens/{id}/revoke-previous", "not yet in CLI: pending, Portal signin-ux (hsulab app token rotate covers rotation)"},
	{"POST /api/v1/admin/app-routes/{id}/service-tokens/{tokenId}/revoke-previous", "not yet in CLI: pending, Portal signin-ux (hsulab route tokens rotate covers rotation)"},
	// Personal addresses (個人網址): the Portal feature exists, the CLI does not implement it yet.
	{"* /api/v1/me/personal-prefix*", "pending: 個人網址 (personal address prefix) has no CLI command yet (Portal contract sync 2026-12-08)"},
	{"* /api/v1/admin/users/{id}/personal-prefix*", "pending: 個人網址 (personal address prefix) has no CLI command yet (Portal contract sync 2026-12-08)"},
	// Administration of people, outside apps.
	{"* /api/v1/admin/users/{id}/email", "not in CLI scope (2026-12-04 decision): admin user management outside apps"},
	{"PATCH /api/v1/admin/users/{id}/username", "not in CLI scope (2026-12-04 decision): admin user management outside apps"},
	// Called by apps and the dashboard, not by people.
	{"* /api/v1/apps/me*", "for apps: an app reads its own users with its access token"},
	{"POST /api/v1/apps/{id}/opened", "dashboard telemetry: records that the directory opened an app"},
	{"GET /api/v1/apps/{id}/icon", "public image the directory shows"},
	{"GET /api/v1/apps/{id}/links/{linkId}/icon", "public image the directory shows"},
	{"POST /api/v1/admin/app-routes/custom-host-check", "the dashboard's pre-save DNS check; saving a custom host runs the same check"},
	// Server internals.
	{"POST /api/v1/admin/app-routes/publish", "deprecated no-op; hidden `route publish` does not call it"},
	{"GET /api/v1/admin/app-routes/sync", "gateway agent status for the admin console"},
	{"* /api/v1/admin/route-drafts*", "unused by any client; candidate for removal (2026-12-04 decision)"},
}

// Exception is an operation, or a pattern of operations, deliberately without a command.
// Pattern is "METHOD /path": METHOD may be "*" for any method, and a trailing "*" in the path
// matches any rest of the path (so "/api/v1/me/mfa*" matches /api/v1/me/mfa and everything below).
type Exception struct {
	Pattern string
	Reason  string
}

// Matches reports whether op ("METHOD /path") falls under the exception.
func (e Exception) Matches(op string) bool {
	pm, pp, ok := strings.Cut(e.Pattern, " ")
	if !ok {
		return false
	}
	om, opath, ok := strings.Cut(op, " ")
	if !ok || (pm != "*" && pm != om) {
		return false
	}
	if prefix, wild := strings.CutSuffix(pp, "*"); wild {
		return strings.HasPrefix(opath, prefix)
	}
	return pp == opath
}

// Commands returns, for every command path, the operations it calls in either API, sorted.
func Commands() map[string][]string {
	out := map[string][]string{}
	for _, m := range []map[string][]string{Site, Portal} {
		for op, cmds := range m {
			for _, c := range cmds {
				out[c] = append(out[c], op)
			}
		}
	}
	for c := range out {
		sort.Strings(out[c])
	}
	return out
}
