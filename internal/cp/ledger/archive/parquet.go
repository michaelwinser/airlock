package archive

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress/zstd"

	"github.com/michaelwinser/airlock/internal/cp/ledger/store/query"
)

// Row is one usage event in an archive file: the file's schema, which is
// documented for external readers (docs/archive.md) and only ever gains
// optional columns. IDs are ULIDs, without the API's type prefixes;
// times are UTC, in microseconds.
type Row struct {
	ID         string    `parquet:"id"`
	At         time.Time `parquet:"at,timestamp(microsecond)"`
	ReceivedAt time.Time `parquet:"received_at,timestamp(microsecond)"`
	EdgeID     string    `parquet:"edge_id,dict"`
	Identity   string    `parquet:"identity,dict"`
	ProjectID  *string   `parquet:"project_id,optional,dict"`
	BuildID    *string   `parquet:"build_id,optional,dict"`
	Ecosystem  string    `parquet:"ecosystem,dict"`
	Kind       string    `parquet:"kind,dict"`
	Purl       string    `parquet:"purl,dict"`
	Version    string    `parquet:"version,dict"`
	VersionID  *int64    `parquet:"version_id,optional"`
	Filename   string    `parquet:"filename"`
	Status     int32     `parquet:"status"`
	Cache      string    `parquet:"cache,dict"`
	Bytes      int64     `parquet:"bytes"`
	DurationMS int64     `parquet:"duration_ms"`
	SourceIP   *string   `parquet:"source_ip,optional,dict"`
	UserAgent  string    `parquet:"user_agent,dict"`
	RequestID  string    `parquet:"request_id"`
}

// rowGroup is how many rows a row group holds, which bounds what the
// writer buffers.
const rowGroup = 100_000

func rowOf(r query.ArchivePageRow) Row {
	out := Row{
		ID: ulid.ULID(r.ID.Bytes).String(), At: r.At.Time.UTC(), ReceivedAt: r.ReceivedAt.Time.UTC(),
		EdgeID: ulid.ULID(r.EdgeID.Bytes).String(), Identity: r.Identity, Ecosystem: r.Ecosystem, Kind: r.Kind,
		Purl: r.Purl, Version: r.Version, Filename: r.Filename, Status: r.Status, Cache: r.Cache, Bytes: r.Bytes,
		DurationMS: r.DurationMs, UserAgent: r.UserAgent, RequestID: r.RequestID,
	}
	if r.ProjectID.Valid {
		s := ulid.ULID(r.ProjectID.Bytes).String()
		out.ProjectID = &s
	}
	if r.BuildID.Valid {
		s := ulid.ULID(r.BuildID.Bytes).String()
		out.BuildID = &s
	}
	if r.VersionID.Valid {
		out.VersionID = &r.VersionID.Int64
	}
	if r.SourceIp != "" {
		out.SourceIP = &r.SourceIp
	}
	return out
}

// writer encodes rows as Parquet and keeps what verifying compares: the
// count and a hash of the IDs in order.
type writer struct {
	pw   *parquet.GenericWriter[Row]
	ids  hash.Hash
	rows int64
	buf  []Row
}

func newWriter(w io.Writer) *writer {
	return &writer{
		pw:  parquet.NewGenericWriter[Row](w, parquet.Compression(&zstd.Codec{}), parquet.MaxRowsPerRowGroup(rowGroup)),
		ids: sha256.New(),
	}
}

func (w *writer) write(rows []query.ArchivePageRow) error {
	w.buf = w.buf[:0]
	for _, r := range rows {
		w.buf = append(w.buf, rowOf(r))
		w.ids.Write(r.ID.Bytes[:])
	}
	if _, err := w.pw.Write(w.buf); err != nil {
		return fmt.Errorf("encode Parquet: %w", err)
	}
	w.rows += int64(len(rows))
	return nil
}

func (w *writer) close() error {
	if err := w.pw.Close(); err != nil {
		return fmt.Errorf("encode Parquet: %w", err)
	}
	return nil
}

// summary is what verifying compares.
type summary struct {
	rows int64
	ids  []byte // SHA-256 of the 16-byte IDs in order
}

// readFile reads an archive file in full: its rows, a hash of their IDs,
// and its SHA-256.
func readFile(f *os.File, size int64, each func(Row) error) (summary, error) {
	pf, err := parquet.OpenFile(f, size)
	if err != nil {
		return summary{}, fmt.Errorf("open Parquet: %w", err)
	}
	r := parquet.NewGenericReader[Row](pf)
	defer func() { _ = r.Close() }()
	ids := sha256.New()
	buf := make([]Row, 1024)
	var s summary
	for {
		n, err := r.Read(buf)
		for _, row := range buf[:n] {
			u, perr := ulid.ParseStrict(row.ID)
			if perr != nil {
				return summary{}, fmt.Errorf("row %d: event ID %q: %w", s.rows, row.ID, perr)
			}
			ids.Write(u[:])
			s.rows++
			if each != nil {
				if err := each(row); err != nil {
					return summary{}, err
				}
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return summary{}, fmt.Errorf("read Parquet: %w", err)
		}
	}
	s.ids = ids.Sum(nil)
	return s, nil
}
