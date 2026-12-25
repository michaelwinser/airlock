package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Scanner is an artifact scanner admission calls (DESIGN §7.6): it
// speaks the engine's scanner contract.
type Scanner struct {
	Name       string
	URL        string
	Token      string // sent as a bearer token if set
	Timeout    time.Duration
	Ecosystems []string // the engine's names; empty for all
}

// Outcomes of a scan.
const (
	ScanPass  = "pass"  // the scanner allowed the artifact
	ScanFail  = "fail"  // it refused it
	ScanError = "error" // it did not answer, or not in the contract: refused (fail closed)
)

// ScanVerdict is one scanner's verdict on an artifact, shipped to the
// control plane as evidence (scan.verdict).
type ScanVerdict struct {
	Scanner   string
	Ecosystem string
	Package   string // versionless package URL
	Version   string
	Filename  string
	Size      int64
	Outcome   string
	Reason    string
	Findings  []ScanFinding
	Took      time.Duration
}

// ScanFinding is one of a verdict's findings, as the scanner gave it.
type ScanFinding struct {
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

// scanAnswer is the contract's response.
type scanAnswer struct {
	Allowed  *bool         `json:"allowed"`
	Reason   string        `json:"reason"`
	Findings []ScanFinding `json:"findings"`
}

// Bounds on what a scanner says, so evidence stays small.
const (
	maxScanAnswer   = 1 << 20
	maxScanFindings = 50
	maxScanText     = 1000
)

// scan has every scanner for req's ecosystem scan the artifact,
// concurrently, with the engine's request as it came (raw, fetch_url
// included). It returns each verdict, in the scanners' order.
func (h *handler) scan(ctx context.Context, raw []byte, req Request, pkg, version string) []ScanVerdict {
	var scanners []Scanner
	for _, s := range h.opts.Scanners {
		if len(s.Ecosystems) == 0 || slices.Contains(s.Ecosystems, req.Ecosystem) {
			scanners = append(scanners, s)
		}
	}
	out := make([]ScanVerdict, len(scanners))
	var wg sync.WaitGroup
	for i, s := range scanners {
		wg.Go(func() {
			start := h.opts.Clock.Now()
			v := h.scanOne(ctx, s, raw)
			v.Scanner, v.Package, v.Version, v.Filename, v.Size = s.Name, pkg, version, req.Filename, max(req.Size, 0)
			v.Ecosystem, _, _ = strings.Cut(strings.TrimPrefix(pkg, "pkg:"), "/")
			v.Took = h.opts.Clock.Now().Sub(start)
			out[i] = v
		})
	}
	wg.Wait()
	return out
}

func (h *handler) scanOne(ctx context.Context, s Scanner, raw []byte) ScanVerdict {
	return callScanner(ctx, h.opts.HTTP, s, raw)
}

// callScanner sends a scanner one request of the engine's contract and
// reads its verdict.
func callScanner(ctx context.Context, client *http.Client, s Scanner, raw []byte) ScanVerdict {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	failed := func(why string) ScanVerdict { return ScanVerdict{Outcome: ScanError, Reason: why} }
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(raw))
	if err != nil {
		return failed("the scanner's URL is not usable")
	}
	r.Header.Set("Content-Type", "application/json")
	if s.Token != "" {
		r.Header.Set("Authorization", "Bearer "+s.Token)
	}
	resp, err := client.Do(r)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return failed(fmt.Sprintf("no answer within %s", s.Timeout))
		}
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err // Without the URL, which may carry a token.
		}
		return failed("unreachable: " + err.Error())
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return failed(fmt.Sprintf("answered HTTP %d", resp.StatusCode))
	}
	var a scanAnswer
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxScanAnswer)).Decode(&a); err != nil || a.Allowed == nil {
		return failed("answered something other than a verdict")
	}
	v := ScanVerdict{Outcome: ScanPass, Reason: clip(a.Reason)}
	if !*a.Allowed {
		v.Outcome = ScanFail
		if v.Reason == "" {
			v.Reason = "refused, without a reason"
		}
	}
	for _, f := range a.Findings[:min(len(a.Findings), maxScanFindings)] {
		v.Findings = append(v.Findings, ScanFinding{Severity: clip(f.Severity), Title: clip(f.Title), Description: clip(f.Description)})
	}
	return v
}

func clip(s string) string {
	if len(s) > maxScanText {
		return s[:maxScanText]
	}
	return s
}

// scanRefusal is the client's refusal when a scanner refused or failed,
// or ok false if every scanner passed.
func scanRefusal(vs []ScanVerdict, pkg, version string) (string, bool) {
	for _, v := range vs {
		switch v.Outcome {
		case ScanFail:
			return fmt.Sprintf("airlock: scanner %s refused %s@%s: %s. The artifact was not cached; if you think this is wrong, "+
				"ask your Airlock operator to review the scan (airlockctl why %s@%s)", v.Scanner, pkg, version, v.Reason, pkg, version), true
		case ScanError:
			return fmt.Sprintf("airlock: scanner %s could not scan %s@%s (%s), and scanning fails closed, so it is refused; "+
				"try again in a few minutes, or ask your Airlock operator", v.Scanner, pkg, version, v.Reason), true
		}
	}
	return "", false
}
