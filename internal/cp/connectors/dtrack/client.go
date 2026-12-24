package dtrack

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// client speaks the parts of Dependency-Track's REST API (v1, as in
// Dependency-Track 4.14) the connector uses.
type client struct {
	base string // without a trailing slash
	key  string
	hc   *http.Client
}

// maxResponse bounds one response body.
const maxResponse = 64 << 20

// pageSize is how many items a list request asks for.
const pageSize = 500

// maxPages bounds a listing, as a guard against a server that never ends.
const maxPages = 1000

// project is a Dependency-Track project version.
type project struct {
	UUID    string `json:"uuid"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Active  *bool  `json:"active"`
}

type component struct {
	UUID string `json:"uuid"`
	PURL string `json:"purl"`
}

// finding is one of a project's findings, as /api/v1/finding lists them.
type finding struct {
	Component     component `json:"component"`
	Vulnerability struct {
		VulnID      string              `json:"vulnId"`
		Source      string              `json:"source"`
		Title       string              `json:"title"`
		Description string              `json:"description"`
		Severity    string              `json:"severity"`
		CVSSv3      float64             `json:"cvssV3BaseScore"`
		Aliases     []map[string]string `json:"aliases"`
	} `json:"vulnerability"`
	Analysis struct {
		State         string `json:"state"`
		Justification string `json:"justification"`
		Detail        string `json:"detail"`
		Suppressed    bool   `json:"isSuppressed"`
	} `json:"analysis"`
}

// errStatus is an answer other than success; its message says which.
type errStatus struct {
	op     string
	status int
	body   string
}

func (e *errStatus) Error() string {
	hint := ""
	switch e.status {
	case http.StatusUnauthorized:
		hint = " (check dtrack.api_key)"
	case http.StatusForbidden:
		hint = " (the API key's team needs BOM_UPLOAD, PROJECT_CREATION_UPLOAD, VIEW_PORTFOLIO and VIEW_VULNERABILITY)"
	}
	return fmt.Sprintf("dependency-track %s: HTTP %d%s: %s", e.op, e.status, hint, e.body)
}

func (c *client) do(ctx context.Context, op, method, path string, body any) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("dependency-track %s: %w", op, err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return nil, fmt.Errorf("dependency-track %s: %w", op, err)
	}
	req.Header.Set("X-Api-Key", c.key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("dependency-track %s: %w", op, redact(err))
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		return nil, &errStatus{op: op, status: resp.StatusCode, body: strings.TrimSpace(string(b))}
	}
	return resp, nil
}

// redact drops the URL from a transport error: dtrack.url may hold
// credentials (CODE-SEC-1).
func redact(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		return fmt.Errorf("%s: %w", u.Op, u.Err)
	}
	return err
}

// upload sends an SBOM to a project version, creating it if missing.
func (c *client) upload(ctx context.Context, name, version string, bom []byte) error {
	resp, err := c.do(ctx, "upload", http.MethodPut, "/api/v1/bom", map[string]any{
		"projectName": name, "projectVersion": version, "autoCreate": true, "bom": base64.StdEncoding.EncodeToString(bom),
	})
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponse))
	return resp.Body.Close() //nolint:wrapcheck // Nothing to add.
}

// list reads every page of a listing into out.
func list[T any](ctx context.Context, c *client, op, path string) ([]T, error) {
	var out []T
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	for page := 1; page <= maxPages; page++ {
		resp, err := c.do(ctx, op, http.MethodGet, path+sep+"pageSize="+strconv.Itoa(pageSize)+"&pageNumber="+strconv.Itoa(page), nil)
		if err != nil {
			return nil, err
		}
		var items []T
		err = json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(&items)
		_ = resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("dependency-track %s: the answer is not a list: %w", op, err)
		}
		out = append(out, items...)
		total, err := strconv.Atoi(resp.Header.Get("X-Total-Count"))
		if err != nil || len(items) < pageSize || len(out) >= total {
			return out, nil
		}
	}
	return nil, fmt.Errorf("dependency-track %s: more than %d pages", op, maxPages)
}

func (c *client) projects(ctx context.Context) ([]project, error) {
	return list[project](ctx, c, "list projects", "/api/v1/project?excludeInactive=true")
}

func (c *client) components(ctx context.Context, p project) ([]component, error) {
	return list[component](ctx, c, "list components of "+p.Name+" "+p.Version, "/api/v1/component/project/"+url.PathEscape(p.UUID))
}

func (c *client) findings(ctx context.Context, p project) ([]finding, error) {
	resp, err := c.do(ctx, "list findings of "+p.Name+" "+p.Version, http.MethodGet, "/api/v1/finding/project/"+url.PathEscape(p.UUID)+"?suppressed=true", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var out []finding
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(&out); err != nil {
		return nil, fmt.Errorf("dependency-track findings of %s %s: %w", p.Name, p.Version, err)
	}
	return out, nil
}
