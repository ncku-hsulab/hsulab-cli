// Package connect holds the Go client for the HsuLab Connect API, generated from the contract in
// hsulab-connect/api/openapi.yaml (copied here by `mise run sync-contracts`). Requests are
// authorized with Connect tokens minted by the Portal (see tokens.go).
//
//go:generate go tool oapi-codegen -config oapi-codegen.yaml openapi.yaml
package connect
