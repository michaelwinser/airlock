//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// latencyBudget is the M1 exit criterion: the edge adds less than this to
// the p99 latency of a cache hit (ROADMAP M1).
const latencyBudget = 5 * time.Millisecond

// TestCacheHitAddedLatency is the M1 benchmark. It fetches one cached npm
// tarball many times straight from the engine (its development-only port)
// and through the edge (TLS, identity, request log), interleaved so both
// see the same machine load, and compares their p99s. Both paths cross the
// same Docker port forwarding, so the difference is what the edge adds.
func TestCacheHitAddedLatency(t *testing.T) {
	const warmup, samples = 50, 1000
	path := cachedTarball(t)
	edge, direct := edgeClient(t), &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}
	viaEdge := func() time.Duration { return timedGet(t, edge, edgeURL()+path, "Bearer e2e-latency") }
	viaEngine := func() time.Duration { return timedGet(t, direct, engineURL()+path, "") }
	for range warmup { // Open keep-alive connections, warm both caches.
		viaEdge()
		viaEngine()
	}

	before := artifactCounts(t, "npm")
	var e, d []time.Duration
	for i := range samples {
		if i%2 == 0 {
			e, d = append(e, viaEdge()), append(d, viaEngine())
		} else {
			d, e = append(d, viaEngine()), append(e, viaEdge())
		}
	}
	after := artifactCounts(t, "npm")
	if after.misses != before.misses || after.hits-before.hits < 2*samples {
		t.Fatalf("not all cache hits: hits +%v, misses +%v over %d fetches", after.hits-before.hits, after.misses-before.misses, 2*samples)
	}

	slices.Sort(e)
	slices.Sort(d)
	var b strings.Builder
	fmt.Fprintf(&b, "cache-hit latency, %d fetches each of %s\n", samples, path)
	fmt.Fprintf(&b, "%-28s %8s %8s %8s %8s\n", "", "p50", "p90", "p99", "max")
	row := func(name string, xs []time.Duration) {
		fmt.Fprintf(&b, "%-28s %8s %8s %8s %8s\n", name, ms(quantile(xs, 0.50)), ms(quantile(xs, 0.90)), ms(quantile(xs, 0.99)), ms(xs[len(xs)-1]))
	}
	row("engine directly", d)
	row("through the edge", e)
	// A difference of maxima means nothing; single outliers dominate both.
	fmt.Fprintf(&b, "%-28s %8s %8s %8s %8s\n", "added by the edge", ms(quantile(e, 0.50)-quantile(d, 0.50)),
		ms(quantile(e, 0.90)-quantile(d, 0.90)), ms(quantile(e, 0.99)-quantile(d, 0.99)), "")
	t.Log("\n" + b.String())

	added := quantile(e, 0.99) - quantile(d, 0.99)
	// Read by demo/m1.sh.
	t.Logf("AIRLOCK_P99_ADDED_MS=%s", ms(added))
	if added >= latencyBudget {
		t.Errorf("the edge adds %s to the p99 of a cache hit; the budget is %s", ms(added), ms(latencyBudget))
	}
}

// cachedTarball returns the edge path of the npm test package's tarball,
// fetched once so the engine has it cached.
func cachedTarball(t *testing.T) string {
	t.Helper()
	npm := cases()[0]
	resp := get(t, edgeClient(t), edgeURL()+"/npm/"+npm.pkg, "Bearer e2e-latency")
	defer func() { _ = resp.Body.Close() }() // Read-only.
	var packument struct {
		Versions map[string]struct {
			Dist struct {
				Tarball string `json:"tarball"`
			} `json:"dist"`
		} `json:"versions"`
	}
	if err := decodeJSON(resp, &packument); err != nil {
		t.Fatal(err)
	}
	path, ok := strings.CutPrefix(packument.Versions[npm.version].Dist.Tarball, edgeURL())
	if !ok {
		t.Fatalf("no tarball link on the edge for %s %s", npm.pkg, npm.version)
	}
	timedGet(t, edgeClient(t), edgeURL()+path, "Bearer e2e-latency")
	return path
}

// timedGet fetches url, reads the whole body, and returns how long it took.
func timedGet(t *testing.T, c *http.Client, url, authz string) time.Duration {
	t.Helper()
	start := time.Now()
	resp := get(t, c, url, authz)
	_, err := io.Copy(io.Discard, resp.Body)
	elapsed := time.Since(start)
	_ = resp.Body.Close() // Fully read; a close error changes nothing.
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d, %v", url, resp.StatusCode, err)
	}
	return elapsed
}

// quantile of sorted xs, nearest rank.
func quantile(xs []time.Duration, q float64) time.Duration {
	i := int(q*float64(len(xs))+0.5) - 1
	return xs[max(0, min(i, len(xs)-1))]
}

func ms(d time.Duration) string { return fmt.Sprintf("%.2fms", float64(d)/float64(time.Millisecond)) }
