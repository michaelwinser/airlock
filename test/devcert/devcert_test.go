package devcert_test

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/shared/snapshot"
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
	if made, err := devcert.Ensure(dir, append(devcert.Hosts, "new-service"), now); err != nil || !made {
		t.Fatalf("Ensure with a new host = %v, %v; want regenerated", made, err)
	}
	later := now.Add(80 * 24 * time.Hour)
	if made, err := devcert.Ensure(dir, devcert.Hosts, later); err != nil || !made {
		t.Fatalf("Ensure near expiry = %v, %v; want regenerated", made, err)
	}

	// A container user other than the host user must be able to read them.
	for _, name := range []string{".", devcert.CAFile, devcert.CertFile, devcert.KeyFile} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o004 == 0 {
			t.Errorf("%s has mode %v: not readable by other users (the edge container)", name, fi.Mode().Perm())
		}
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

func TestEnsureSigningKeyOnce(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	made, err := devcert.EnsureSigningKey(dir)
	if err != nil || !made {
		t.Fatalf("first run: made %v, %v", made, err)
	}
	key, err := snapshot.LoadPrivateKey(filepath.Join(dir, devcert.SigningKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := snapshot.LoadPublicKey(filepath.Join(dir, devcert.SigningPubKeyFile))
	if err != nil || !pub.Equal(key.Public()) {
		t.Fatalf("public key does not match: %v", err)
	}
	if made, err := devcert.EnsureSigningKey(dir); err != nil || made {
		t.Errorf("second run: made %v, %v; want the key kept", made, err)
	}
}
