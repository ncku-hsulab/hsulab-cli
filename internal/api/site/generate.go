// Package site holds Go types generated from the website API's OpenAPI contract.
//
// openapi.json is a copy of the website's committed contract (website/openapi/website-api.json).
// Regenerate after the website contract changes with `make generate` (SITE_OPENAPI overrides
// the source path).
package site

//go:generate go tool oapi-codegen -config oapi-codegen.yaml openapi.json
