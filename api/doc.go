// Package api is the control plane's public API, generated from
// openapi.yaml (ARCH-API-1): request and response types, the strict server
// interface that internal/cp/api implements, and the client airlockctl
// uses. Never edit api.gen.go; change openapi.yaml and run `make generate`
// (CODE-GEN-1).
package api

//go:generate oapi-codegen -config oapi-codegen.yaml openapi.yaml
