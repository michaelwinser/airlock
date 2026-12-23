package devcert_test

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/test/devcert"
)

func TestEnsureWritesAVerifiableChainOnce(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Now()
	made, err := devcert.Ensure(dir, devcert.Hosts, now)
	if err != nil || !made {
		t.Fatalf("Ensure = %v, %v; want generated", made, err)
	}
	if made, err := devcert.Ensure(dir, devcert.Hosts, now); err != nil || made {
		t.Fatalf("second Ensure = %v, %v; want reuse", made, err)
	}
	later := now.Add(80 * 24 * time.Hour)
	if made, err := devcert.Ensure(dir, devcert.Hosts, later); err != nil || !made {
		t.Fatalf("Ensure near expiry = %v, %v; want regenerated", made, err)
	}

	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, devcert.CertFile), filepath.Join(dir, devcert.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, devcert.CAFile))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range devcert.Hosts {
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: pool, CurrentTime: later}); err != nil {
			t.Errorf("verify for %s: %v", host, err)
		}
	}
}
