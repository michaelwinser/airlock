package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
)

// maxCargoConfig bounds the config.json the gateway will buffer to rewrite
// (CODE-HTTP-4). Real ones are under 200 bytes.
const maxCargoConfig = 64 << 10

var errCargoConfigTooLarge = errors.New("cargo config.json exceeds the rewrite limit")

// rewriteCargoConfig adds `"auth-required": true` to the sparse index's
// config.json. Cargo sends its token only to registries that declare this
// (https://doc.rust-lang.org/cargo/reference/registry-index.html#index-configuration),
// and the engine does not (DESIGN §11, U5). Cargo first fetches config.json
// without credentials and retries with its token after the gateway's 401,
// so the rewritten document is only ever served to identified clients.
func rewriteCargoConfig(resp *http.Response) error {
	if resp.Request.URL.Path != cargoConfigPath || resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCargoConfig+1))
	closeErr := resp.Body.Close()
	if err != nil {
		return fmt.Errorf("read cargo config.json: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("close cargo config.json: %w", closeErr)
	}
	if len(body) > maxCargoConfig {
		return errCargoConfigTooLarge
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("parse cargo config.json: %w", err)
	}
	doc["auth-required"] = true
	out, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("encode cargo config.json: %w", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	// The body changed, so the engine's validators no longer describe it.
	resp.Header.Del("ETag")
	resp.Header.Del("Last-Modified")
	return nil
}
