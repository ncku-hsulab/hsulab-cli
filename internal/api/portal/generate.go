// Package portal holds Go types generated from the Portal's OpenAPI contract.
//
// openapi.json is a trimmed copy of the Portal's committed contract
// (portal/apps/api/openapi.json) limited to the endpoints the CLI calls. Regenerate after the
// Portal contract changes with `make generate` (PORTAL_OPENAPI overrides the source path).
package portal

//go:generate go tool oapi-codegen -config oapi-codegen.yaml openapi.json
