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
	"strings"
	"time"

	"github.com/michaelwinser/airlock/internal/shared/affected"
	"github.com/michaelwinser/airlock/internal/shared/rules"
)

// Schemas: the snapshot's versions. The control plane serves v2 to edges
// that ask for it and v1 to the rest; edges read both (N-1 skew,
// ARCH-API-4, DESIGN §7.4).
const (
	SchemaV1 = "airlock.snapshot/v1"
	SchemaV2 = "airlock.snapshot/v2"
	Schema   = SchemaV2 // the current version
)

// ModeAsserted is the identity mode of stage 1: clients name their
// project, unverified (DESIGN §5).
const ModeAsserted = "asserted"

// Snapshot is what an edge decides by. Within a schema version, fields
// are only ever added (ARCH-API-4): edges ignore fields they do not know.
// A v1 snapshot has only the identity part.
type Snapshot struct {
	Schema   string    `json:"schema"`
	Revision int64     `json:"revision"`
	IssuedAt time.Time `json:"issued_at"`
	Identity Identity  `json:"identity"`

	// From v2. Policy is nil when no policy is in force: then nothing is
	// refused by policy.
	Policy    *Policy    `json:"policy,omitempty"`
	Decisions *Decisions `json:"decisions,omitempty"`
	Cooldown  *Cooldown  `json:"cooldown,omitempty"`
	// Exemptions, from M6, are the versions approvers approved and the
	// versions and packages waivers cover, sorted by PURL: admission
	// applies them, and an approved version leaves cooldown. An edge from
	// before M6 ignores them, and goes on refusing (ARCH-FAIL-2).
	Exemptions []Exemption `json:"exemptions,omitempty"`
	Advisories *PartRef    `json:"advisories,omitempty"` // the advisory index (AdvisoryIndex), fetched separately
	// Scans, from M7, are the rescans scan rules ask for: an edge holding
	// an artifact has it scanned and ships the verdict (DESIGN §7.6). An
	// edge from before M7 ignores them; the requirement's denials reach it
	// as decisions.
	Scans *Scans `json:"scans,omitempty"`
}

// Scans are what the control plane asks edges to scan.
type Scans struct {
	Requested []ScanRequest `json:"requested"` // oldest first
}

// ScanRequest asks for a version's artifact to be scanned by a scanner.
type ScanRequest struct {
	PURL     string    `json:"purl"` // versioned
	Scanner  string    `json:"scanner"`
	Filename string    `json:"filename"`
	Path     string    `json:"path"`  // where edges serve it, below their base URL
	Since    time.Time `json:"since"` // when it was first asked for
}

// Policy is the compiled policy in force: every policy document's rules,
// and the fail mode (closed if any document says so).
type Policy struct {
	FailMode string       `json:"fail_mode"` // closed or open
	Rules    []rules.Rule `json:"rules"`
}

// Decisions are the decisions edges enforce.
type Decisions struct {
	Denied []Denied `json:"denied"` // sorted by PURL
}

// Denied is a version the policy module refuses: denied, or pending
// approval. An edge from before M6 ignores State and refuses both, with
// the reason (ARCH-FAIL-2); an edge reads a missing State, as snapshots
// from before M6 have, as denied.
type Denied struct {
	PURL   string `json:"purl"`            // versioned package URL
	ID     string `json:"id"`              // decision ID
	State  string `json:"state,omitempty"` // denied or pending (from M6)
	Reason string `json:"reason"`
}

// Exemption lifts rules for a version, or for every version of a
// package (DESIGN §7.5).
type Exemption struct {
	PURL     string   `json:"purl"`               // versioned, or versionless for every version
	Approved bool     `json:"approved,omitempty"` // an approver approved the version
	Waived   []string `json:"waived,omitempty"`   // rule IDs waivers waive
	Reason   string   `json:"reason,omitempty"`   // who exempted it and why, for the engine's cooldown exemption
}

// Cooldown is the minimum age of new versions, per ecosystem (package URL
// type), from the enforce age rules in force.
type Cooldown struct {
	Ecosystems map[string]rules.Duration `json:"ecosystems"`
}

// PartRef names a part of the snapshot served on its own, by the SHA-256
// of its JSON, so an edge fetches it only when it changes, and verifies
// it against this signed digest.
type PartRef struct {
	Digest string `json:"digest"` // hex SHA-256 of the part's JSON
	Size   int64  `json:"size"`   // bytes of JSON
}

// AdvisorySchema names the advisory index's version.
const AdvisorySchema = "airlock.advisories/v1"

// AdvisoryIndex is every advisory that is not withdrawn for the
// ecosystems policy covers, by versionless package URL, with what each
// says of that package: admission matches it against versions the control
// plane has not seen.
type AdvisoryIndex struct {
	Schema   string                       `json:"schema"`
	Packages map[string][]IndexedAdvisory `json:"packages"`
}

// IndexedAdvisory is one advisory of one package.
type IndexedAdvisory struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Severity string   `json:"severity"`
	CVSS     float64  `json:"cvss,omitempty"`
	affected.Package
}

// Advisories returns the advisories in the index that affect a version,
// as rules see them.
func (x *AdvisoryIndex) Advisories(pkg, version string) []rules.Advisory {
	if x == nil {
		return nil
	}
	scheme, _, _ := strings.Cut(strings.TrimPrefix(pkg, "pkg:"), "/")
	var out []rules.Advisory
	for _, a := range x.Packages[pkg] {
		if a.Affects(scheme, version) {
			aliases := a.Aliases
			if aliases == nil {
				aliases = []string{}
			}
			out = append(out, rules.Advisory{ID: a.ID, Aliases: aliases, Severity: a.Severity, CVSS: a.CVSS})
		}
	}
	return out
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
	if s.Schema != SchemaV1 && s.Schema != SchemaV2 {
		return Snapshot{}, fmt.Errorf("%w: %q (this edge reads %s and %s)", ErrSchema, s.Schema, SchemaV1, SchemaV2)
	}
	if s.Schema == SchemaV1 { // Whatever else it carries, v1 has no policy.
		s.Policy, s.Decisions, s.Cooldown, s.Advisories, s.Exemptions = nil, nil, nil, nil, nil
	}
	if s.Decisions != nil && !slices.IsSortedFunc(s.Decisions.Denied, func(a, b Denied) int { return strings.Compare(a.PURL, b.PURL) }) {
		return Snapshot{}, fmt.Errorf("%w: denied decisions are not sorted", ErrMalformed)
	}
	if !slices.IsSortedFunc(s.Exemptions, func(a, b Exemption) int { return strings.Compare(a.PURL, b.PURL) }) {
		return Snapshot{}, fmt.Errorf("%w: exemptions are not sorted", ErrMalformed)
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

// Denial returns the denied decision on a versioned package URL, if any.
func (d *Decisions) Denial(purl string) (Denied, bool) {
	if d == nil {
		return Denied{}, false
	}
	i, ok := slices.BinarySearchFunc(d.Denied, purl, func(e Denied, p string) int { return strings.Compare(e.PURL, p) })
	if !ok {
		return Denied{}, false
	}
	return d.Denied[i], true
}

// Exempt returns what exemptions say about a version: those of the
// versioned package URL and of its package, combined. pkg is the
// versionless package URL.
func (s *Snapshot) Exempt(pkg, version string) rules.Exemption {
	var ex rules.Exemption
	for _, p := range []string{pkg, pkg + "@" + version} {
		i, ok := slices.BinarySearchFunc(s.Exemptions, p, func(e Exemption, p string) int { return strings.Compare(e.PURL, p) })
		if !ok {
			continue
		}
		e := s.Exemptions[i]
		ex.Approved = ex.Approved || e.Approved
		ex.Waived = append(ex.Waived, e.Waived...)
	}
	return ex
}

// SortExemptions sorts exemptions as snapshots carry them.
func SortExemptions(es []Exemption) {
	slices.SortFunc(es, func(a, b Exemption) int { return strings.Compare(a.PURL, b.PURL) })
}

// V1 returns the snapshot as a v1 snapshot: its identity part, for edges
// from before M4.
func (s Snapshot) V1() Snapshot {
	return Snapshot{Schema: SchemaV1, Revision: s.Revision, IssuedAt: s.IssuedAt, Identity: s.Identity}
}
