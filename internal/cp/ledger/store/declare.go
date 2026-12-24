package store

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/michaelwinser/airlock/internal/cp/catalog"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/ledger/store/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
)

// Declare implements ledger.Service. Each part is recorded in its own
// transaction; the catalog and identity rows it needs are created first,
// idempotently, as Ingest does.
func (s *Store) Declare(ctx context.Context, parts []ledger.DeclaredPart) (ledger.Result, error) {
	var res ledger.Result
	if len(parts) > ledger.MaxBatch {
		return res, fmt.Errorf("%w: %d, more than %d", ledger.ErrTooLarge, len(parts), ledger.MaxBatch)
	}
	now := s.clk.Now().UTC()
	for _, p := range parts {
		if reason := checkPart(p, now); reason != "" {
			res.Rejected = append(res.Rejected, ledger.Rejection{ID: p.ID, Reason: reason})
			continue
		}
		fresh, err := s.declare(ctx, p, now)
		if err != nil {
			return ledger.Result{}, err
		}
		if fresh {
			res.Accepted++
		} else {
			res.Duplicates++
		}
	}
	return res, nil
}

func (s *Store) declare(ctx context.Context, p ledger.DeclaredPart, now time.Time) (bool, error) {
	who, _ := shared.Parse(p.Identity) // checkPart checked it.
	observed, err := s.identity.Observe(ctx, []shared.Identity{who})
	if err != nil {
		return false, fmt.Errorf("observe identity: %w", err)
	}
	project, err := postgres.UUID(observed[who].ProjectID)
	if err != nil {
		return false, fmt.Errorf("project id: %w", err)
	}
	build, err := postgres.UUID(observed[who].BuildID)
	if err != nil {
		return false, fmt.Errorf("build id: %w", err)
	}
	seen := make([]catalog.Seen, len(p.Components))
	for i, c := range p.Components {
		seen[i] = catalog.Seen{Ecosystem: purlType(c.Package), Package: c.Package, Version: c.Version, At: p.At}
	}
	versions, err := s.catalog.Record(ctx, seen)
	if err != nil {
		return false, fmt.Errorf("record declared packages: %w", err)
	}
	ids := make([]int64, len(p.Components))
	scopes := make([]string, len(p.Components))
	for i, c := range p.Components {
		ids[i] = versions[catalog.VersionKey{Package: c.Package, Version: c.Version}]
		scopes[i] = c.Scope
	}
	fresh := true
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		_, err := q.AddDeclaredPart(ctx, query.AddDeclaredPartParams{
			BuildID: build, Sha256: p.SHA256, ProjectID: project, File: p.File, Ecosystem: p.Ecosystem, Bytes: p.Bytes,
			Parts: int32(p.Parts), Part: int32(p.Part), DeclaredAt: ts(p.At), ReceivedAt: ts(now), //nolint:gosec // G115: checkPart bounds both.
		})
		if errors.Is(err, pgx.ErrNoRows) {
			fresh = false
			return nil
		}
		if err != nil {
			return fmt.Errorf("record declared part: %w", err)
		}
		if err := q.AddDeclaredComponents(ctx, query.AddDeclaredComponentsParams{BuildID: build, Sha256: p.SHA256, VersionIds: ids, Scopes: scopes}); err != nil {
			return fmt.Errorf("record declared components: %w", err)
		}
		return nil
	})
	return fresh, err //nolint:wrapcheck // Wrapped inside.
}

// checkPart returns why a part is invalid, or "".
func checkPart(p ledger.DeclaredPart, now time.Time) string {
	if _, err := postgres.UUID(p.ID); err != nil {
		return "id is not a ULID"
	}
	who, err := shared.Parse(p.Identity)
	switch {
	case err != nil || who.Build == "":
		return "a declared file needs an identity that names a build"
	case p.At.IsZero() || p.At.Before(now.Add(-maxAge)) || p.At.After(now.Add(maxSkew)):
		return "at is missing, too old or in the future"
	case p.File == "" || len(p.File) > ledger.MaxDeclaredFileName:
		return "file is missing or too long"
	case len(p.SHA256) != 64 || !isHex(p.SHA256):
		return "file_sha256 is not a SHA-256"
	case p.Ecosystem == "" || len(p.Ecosystem) > 32:
		return "ecosystem is missing"
	case p.Parts < 1 || p.Parts > ledger.MaxDeclaredParts || p.Part < 1 || p.Part > p.Parts:
		return fmt.Sprintf("part %d of %d is out of range", p.Part, p.Parts)
	case len(p.Components) > ledger.MaxPartComponents:
		return fmt.Sprintf("%d components in one part, more than %d", len(p.Components), ledger.MaxPartComponents)
	case p.Bytes < 0:
		return "bytes cannot be negative"
	}
	for _, c := range p.Components {
		if purlType(c.Package) == "" || c.Version == "" || len(c.Package) > maxField || len(c.Version) > maxField || len(c.Scope) > 32 {
			return fmt.Sprintf("component %.80q %.40q is not a versionless package URL and a version", c.Package, c.Version)
		}
	}
	return ""
}

// purlType is a versionless package URL's type, the catalog's
// ecosystem, or "" if it is not one.
func purlType(purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	t, name, ok2 := strings.Cut(rest, "/")
	if !ok || !ok2 || t == "" || len(t) > 32 || name == "" || strings.ContainsAny(purl, "@?#") {
		return ""
	}
	return t
}

func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}
