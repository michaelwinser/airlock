// Package devcert makes a private certificate authority and a server
// certificate for the development stack and tests. Package clients need
// HTTPS (Go sends credentials over nothing else; docs/ecosystems.md), so the
// dev edge serves TLS like a real one. Test infrastructure only: never use
// these certificates outside a developer machine or CI.
package devcert

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// File names written by Ensure.
const (
	CAFile   = "ca.crt"
	CertFile = "tls.crt"
	KeyFile  = "tls.key"
)

// Lifetimes. Ensure regenerates everything once the server certificate is
// within renewBefore of expiry.
const (
	lifetime    = 90 * 24 * time.Hour
	renewBefore = 14 * 24 * time.Hour
)

// Hosts the development certificate is valid for: the host's loopback name
// and address, and the compose service names of the edge and the control
// plane.
var Hosts = []string{"localhost", "127.0.0.1", "edge", "cp"}

// Ensure makes sure dir holds a CA and a server certificate for hosts,
// valid at now, generating new ones if they are missing or near expiry. It
// reports whether it generated.
func Ensure(dir string, hosts []string, now time.Time) (bool, error) {
	if valid(filepath.Join(dir, CertFile), hosts, now) {
		return false, nil
	}
	// World-readable: the edge container's user is not the host user, and
	// Docker on Linux enforces host permissions on bind mounts. These are
	// development-only credentials.
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: see above.
		return false, fmt.Errorf("create %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // G302: see above.
		return false, fmt.Errorf("chmod %s: %w", dir, err)
	}
	ca, cert, key, err := Generate(hosts, now)
	if err != nil {
		return false, err
	}
	for name, b := range map[string][]byte{CAFile: ca, CertFile: cert} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil { //nolint:gosec // G306: certificates are public.
			return false, fmt.Errorf("write %s: %w", name, err)
		}
	}
	// 0644 so the edge container's non-root user can read it from a bind
	// mount. Development key only.
	if err := os.WriteFile(filepath.Join(dir, KeyFile), key, 0o644); err != nil { //nolint:gosec // G306: development-only key, read by a container user.
		return false, fmt.Errorf("write %s: %w", KeyFile, err)
	}
	return true, nil
}

// Snapshot signing key files that EnsureSigningKey writes.
const (
	SigningKeyFile    = "snapshot-signing.key"
	SigningPubKeyFile = "snapshot-signing.pub"
)

// EnsureSigningKey makes sure dir holds a snapshot signing key pair,
// generating one if either half is missing. Keys do not expire; replacing
// one makes edges refuse snapshots until they have the new public key.
// It reports whether it generated.
func EnsureSigningKey(dir string) (bool, error) {
	_, errK := os.Stat(filepath.Join(dir, SigningKeyFile))
	_, errP := os.Stat(filepath.Join(dir, SigningPubKeyFile))
	if errK == nil && errP == nil {
		return false, nil
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return false, fmt.Errorf("generate signing key: %w", err)
	}
	private, public, err := snapshot.EncodeKeys(key)
	if err != nil {
		return false, err //nolint:wrapcheck // Says what failed.
	}
	// 0644, like the TLS key: read by a container user. Development only.
	for name, b := range map[string][]byte{SigningKeyFile: private, SigningPubKeyFile: public} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil { //nolint:gosec // G306: development-only key, read by a container user.
			return false, fmt.Errorf("write %s: %w", name, err)
		}
	}
	return true, nil
}

// valid reports whether certFile is current at now and covers every host.
func valid(certFile string, hosts []string, now time.Time) bool {
	b, err := os.ReadFile(certFile) //nolint:gosec // G304: path built by Ensure.
	if err != nil {
		return false
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return false
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !now.After(c.NotBefore) || !now.Add(renewBefore).Before(c.NotAfter) {
		return false
	}
	for _, h := range hosts {
		if c.VerifyHostname(h) != nil {
			return false
		}
	}
	return true
}

// Generate returns PEM-encoded CA certificate, server certificate (signed
// by the CA, for hosts) and server key.
func Generate(hosts []string, now time.Time) (caPEM, certPEM, keyPEM []byte, err error) {
	if len(hosts) == 0 {
		return nil, nil, nil, errors.New("devcert: no hosts")
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "Airlock development CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(lifetime),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create CA: %w", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse CA: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: hosts[0]},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(lifetime),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("encode key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return big.NewInt(time.Now().UnixNano()) //nolint:forbidigo // Fallback serial for a dev certificate; crypto/rand does not fail.
	}
	return n
}
