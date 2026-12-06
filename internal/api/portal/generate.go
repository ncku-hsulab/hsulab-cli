// Package portal holds Go types generated from the Portal's OpenAPI contract.
//
// openapi.json is a trimmed copy of the Portal's public contract (what production serves at
// /api/openapi.json; portal/apps/api/openapi.public.json in a checkout) limited to the endpoints
// the CLI calls. Refresh it with `mise run sync-contracts` (PORTAL_OPENAPI overrides the source).
package portal

//go:generate go tool oapi-codegen -config oapi-codegen.yaml openapi.json
