package fixtureregistry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// eicar is the EICAR antivirus test file's signature, which every virus
// scanner reports; it is harmless.
const eicar = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

// Scanner is a fixture artifact scanner for e2e tests and demos, mounted
// at /scan: it speaks the engine's scanner contract (POST the engine's
// request, answer {allowed, reason, findings}). Like a real scanner it
// fetches the artifact from the request's fetch_url, and it answers an
// error if it cannot. It refuses an artifact whose package name contains
// "-mal-", or whose bytes contain the EICAR test signature, as
// Fixture.Malware; it allows everything else.
type Scanner struct {
	// HTTP fetches artifacts; nil means a client with a 20s timeout.
	HTTP *http.Client
}

func (s *Scanner) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST a scan request", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Name     string `json:"name"`
		Version  string `json:"version"`
		PURL     string `json:"purl"`
		FetchURL string `json:"fetch_url"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil || req.FetchURL == "" {
		http.Error(w, "want the engine's scan request, with fetch_url", http.StatusBadRequest)
		return
	}
	body, err := s.fetch(r.Context(), req.FetchURL)
	if err != nil {
		http.Error(w, "cannot fetch the artifact: "+err.Error(), http.StatusBadGateway)
		return
	}
	answer := map[string]any{"allowed": true}
	if strings.Contains(req.Name, "-mal-") || bytes.Contains(body, []byte(eicar)) {
		answer = map[string]any{
			"allowed": false, "reason": "Fixture.Malware FOUND",
			"findings": []map[string]string{{"severity": "critical", "title": "Fixture.Malware", "description": "the fixture scanner's test signature, in " + req.PURL}},
		}
	}
	writeJSON(w, answer)
}

func (s *Scanner) fetch(ctx context.Context, u string) ([]byte, error) {
	hc := s.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch_url: %w", err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch: HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return nil, fmt.Errorf("fetch: %w", err)
	}
	return b, nil
}
