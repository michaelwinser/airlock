// Package snapshot is the signed state the control plane gives edges
// (DESIGN §8.2, ADR-3): everything an edge needs to decide requests on its
// own. The control plane signs it with an ed25519 key that never leaves
// it; edges verify it with the public key they are configured with.
//
// On the wire a snapshot is an Envelope: the snapshot's JSON bytes as
// they were signed, the signing key's ID, and the signature over those
// bytes. Signing the bytes, rather than a re-encoding of them, means
// verifiers need no canonical JSON.
package snapshot

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"
)

// Schema names this version of the snapshot.
const Schema = "airlock.snapshot/v1"

// ModeAsserted is the identity mode of stage 1: clients name their
// project, unverified (DESIGN §5).
const ModeAsserted = "asserted"

// Snapshot is what an edge decides by. Fields are only ever added
// (ARCH-API-4): edges ignore fields they do not know.
type Snapshot struct {
	Schema   string    `json:"schema"`
	Revision int64     `json:"revision"`
	IssuedAt time.Time `json:"issued_at"`
	Identity Identity  `json:"identity"`
}

// Identity is the identity part of a snapshot (DESIGN §5).
type Identity struct {
	Mode                     string   `json:"mode"`
	RequireRegisteredProject bool     `json:"require_registered_project"`
	RegisteredProjects       []string `json:"registered_projects"` // sorted
}

// Registered reports whether project is registered.
func (i Identity) Registered(project string) bool {
	_, ok := slices.BinarySearch(i.RegisteredProjects, project)
	return ok
}

// Envelope is a signed snapshot, as served.
type Envelope struct {
	Snapshot  json.RawMessage `json:"snapshot"`
	KeyID     string          `json:"key_id"`
	Signature string          `json:"signature"` // "ed25519:" and the base64url signature of Snapshot
}

const sigPrefix = "ed25519:"

// Errors from Open. Callers test them with errors.Is (CODE-ERR-3).
var (
	ErrMalformed = errors.New("malformed snapshot")
	ErrBadKey    = errors.New("snapshot signed with an unknown key")
	ErrSignature = errors.New("snapshot signature does not verify")
	ErrSchema    = errors.New("snapshot schema not supported")
)

// Sign encodes s and signs it with key.
func Sign(s Snapshot, key ed25519.PrivateKey) ([]byte, error) {
	if s.Identity.RegisteredProjects == nil {
		s.Identity.RegisteredProjects = []string{} // [] rather than null on the wire.
	}
	body, err := json.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("encode snapshot: %w", err)
	}
	pub, _ := key.Public().(ed25519.PublicKey)
	env, err := json.Marshal(Envelope{
		Snapshot:  body,
		KeyID:     KeyID(pub),
		Signature: sigPrefix + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, body)),
	})
	if err != nil {
		return nil, fmt.Errorf("encode snapshot envelope: %w", err)
	}
	return env, nil
}

// Open verifies a signed envelope with pub and returns its snapshot.
func Open(envelope []byte, pub ed25519.PublicKey) (Snapshot, error) {
	var env Envelope
	if err := json.Unmarshal(envelope, &env); err != nil {
		return Snapshot{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if env.KeyID != KeyID(pub) {
		return Snapshot{}, fmt.Errorf("%w %q; this edge trusts %q", ErrBadKey, env.KeyID, KeyID(pub))
	}
	enc, ok := bytes.CutPrefix([]byte(env.Signature), []byte(sigPrefix))
	if !ok {
		return Snapshot{}, fmt.Errorf("%w: the signature is not ed25519", ErrMalformed)
	}
	sig, err := base64.RawURLEncoding.DecodeString(string(enc))
	if err != nil {
		return Snapshot{}, fmt.Errorf("%w: signature: %w", ErrMalformed, err)
	}
	if !ed25519.Verify(pub, env.Snapshot, sig) {
		return Snapshot{}, ErrSignature
	}
	var s Snapshot
	if err := json.Unmarshal(env.Snapshot, &s); err != nil {
		return Snapshot{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if s.Schema != Schema {
		return Snapshot{}, fmt.Errorf("%w: %q (this edge reads %s)", ErrSchema, s.Schema, Schema)
	}
	if !slices.IsSorted(s.Identity.RegisteredProjects) {
		return Snapshot{}, fmt.Errorf("%w: registered projects are not sorted", ErrMalformed)
	}
	return s, nil
}

// KeyID names a public key: the first 8 bytes of its SHA-256, in hex.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// LoadPrivateKey reads an ed25519 private key from a PEM file (PKCS #8,
// as `openssl genpkey -algorithm ed25519` writes).
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	der, err := readPEM(path, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	key, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("read %s: a %T, not an ed25519 key", path, k)
	}
	return key, nil
}

// LoadPublicKey reads an ed25519 public key from a PEM file (PKIX, as
// `openssl pkey -pubout` writes).
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	der, err := readPEM(path, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	key, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("read %s: a %T, not an ed25519 key", path, k)
	}
	return key, nil
}

// EncodeKeys returns PEM encodings of key and its public half.
func EncodeKeys(key ed25519.PrivateKey) (private, public []byte, err error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("encode private key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, nil, fmt.Errorf("encode public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), nil
}

func readPEM(path, typ string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the path is configuration.
	if err != nil {
		return nil, fmt.Errorf("read key: %w", err)
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != typ {
		return nil, fmt.Errorf("read %s: no PEM %q block", path, typ)
	}
	return block.Bytes, nil
}
