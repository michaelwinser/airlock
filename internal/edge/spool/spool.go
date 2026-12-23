// Package spool is the edge's durable outbox for usage events (DESIGN
// §4.2): segmented, append-only files in one directory, written with
// fsync, so events survive a control-plane outage and an edge restart.
//
// Records are lines of bytes (JSON, to the shipper). Appends go to the
// open segment, "<ulid>.open"; Seal renames it "<ulid>.seg". The shipper
// sends sealed segments oldest first, each as one batch whose events
// are idempotent, and removes a segment once the control plane has it. A
// segment holds at most MaxRecords records.
//
// A crash can leave a partial last line, which Read skips, and an open
// segment, which Open seals. The spool is bounded by MaxBytes: past it,
// Append refuses with ErrFull rather than block package clients
// (ARCH-PLANE-1); the caller counts what it drops.
package spool

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/michaelwinser/airlock/internal/shared/id"
)

const (
	openExt   = ".open"
	sealedExt = ".seg"
)

// ErrFull means the spool holds MaxBytes already.
var ErrFull = errors.New("spool is full")

// Options configure a Spool.
type Options struct {
	Dir string
	// MaxBytes bounds the spool's total size on disk.
	MaxBytes int64
	// MaxRecords bounds the records in one segment: one shipped batch.
	MaxRecords int
	// IDs names segments; ULIDs sort them oldest first.
	IDs id.Generator
}

// Spool is safe for concurrent use.
type Spool struct {
	opts Options

	mu      sync.Mutex // guards the fields below
	cur     *os.File   // the open segment, or nil
	curName string
	curN    int   // records in cur
	size    int64 // bytes of all segments
}

// Segment is a sealed segment's records.
type Segment struct {
	Name    string // its ID, also the batch ID
	Records [][]byte
}

// Open opens the spool in opts.Dir, creating it, and seals any segment a
// previous process left open.
func Open(opts Options) (*Spool, error) {
	if opts.MaxBytes <= 0 || opts.MaxRecords <= 0 || opts.IDs == nil {
		return nil, errors.New("spool: MaxBytes, MaxRecords and IDs are required")
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("create spool directory: %w", err)
	}
	s := &Spool{opts: opts}
	entries, err := os.ReadDir(opts.Dir)
	if err != nil {
		return nil, fmt.Errorf("read spool directory: %w", err)
	}
	for _, e := range entries {
		name := e.Name()
		switch filepath.Ext(name) {
		case openExt:
			sealed := strings.TrimSuffix(name, openExt) + sealedExt
			if err := os.Rename(s.path(name), s.path(sealed)); err != nil {
				return nil, fmt.Errorf("seal leftover segment: %w", err)
			}
			name = sealed
		case sealedExt:
		default:
			continue
		}
		info, err := os.Stat(s.path(name))
		if err != nil {
			return nil, fmt.Errorf("stat spool segment: %w", err)
		}
		s.size += info.Size()
	}
	return s, nil
}

func (s *Spool) path(name string) string { return filepath.Join(s.opts.Dir, name) }

// Append writes records to the open segment and syncs it, sealing
// segments as they fill. Records must not contain newlines.
func (s *Spool) Append(records [][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for _, r := range records {
		if bytes.IndexByte(r, '\n') >= 0 {
			return errors.New("spool: a record contains a newline")
		}
		n += int64(len(r)) + 1
	}
	if s.size+n > s.opts.MaxBytes {
		return ErrFull
	}
	for len(records) > 0 {
		n, err := s.appendChunk(records)
		if err != nil {
			return err
		}
		records = records[n:]
	}
	return nil
}

// appendChunk writes as many records as fit in the open segment, opening
// one if needed and sealing it when full, and returns how many it wrote.
func (s *Spool) appendChunk(records [][]byte) (int, error) {
	if s.cur == nil {
		if err := s.openSegment(); err != nil {
			return 0, err
		}
	}
	take := min(len(records), s.opts.MaxRecords-s.curN)
	var buf bytes.Buffer
	for _, r := range records[:take] {
		buf.Write(r)
		buf.WriteByte('\n')
	}
	w, err := s.cur.Write(buf.Bytes())
	s.size += int64(w)
	if err == nil {
		err = s.cur.Sync()
	}
	if err != nil {
		// Seal what is there, so a later append cannot follow a partial
		// line; Read drops that line.
		return 0, errors.Join(fmt.Errorf("write spool: %w", err), s.sealLocked())
	}
	s.curN += take
	if s.curN >= s.opts.MaxRecords {
		if err := s.sealLocked(); err != nil {
			return take, err
		}
	}
	return take, nil
}

func (s *Spool) openSegment() error {
	name := s.opts.IDs.New()
	f, err := os.OpenFile(s.path(name+openExt), os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open spool segment: %w", err)
	}
	s.cur, s.curName, s.curN = f, name, 0
	return nil
}

// Seal closes the open segment, if it has records, so it can be shipped.
func (s *Spool) Seal() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sealLocked()
}

func (s *Spool) sealLocked() error {
	if s.cur == nil {
		return nil
	}
	if err := s.cur.Close(); err != nil {
		return fmt.Errorf("close spool segment: %w", err)
	}
	s.cur = nil
	if err := os.Rename(s.path(s.curName+openExt), s.path(s.curName+sealedExt)); err != nil {
		return fmt.Errorf("seal spool segment: %w", err)
	}
	return syncDir(s.opts.Dir)
}

// Oldest returns the oldest sealed segment, or ok=false if there is none.
func (s *Spool) Oldest() (seg Segment, ok bool, err error) {
	names, err := s.sealed()
	if err != nil || len(names) == 0 {
		return Segment{}, false, err
	}
	name := names[0]
	b, err := os.ReadFile(s.path(name + sealedExt))
	if err != nil {
		return Segment{}, false, fmt.Errorf("read spool segment: %w", err)
	}
	return Segment{Name: name, Records: Read(b)}, true, nil
}

func (s *Spool) sealed() ([]string, error) {
	entries, err := os.ReadDir(s.opts.Dir)
	if err != nil {
		return nil, fmt.Errorf("read spool directory: %w", err)
	}
	var names []string
	for _, e := range entries {
		if base, ok := strings.CutSuffix(e.Name(), sealedExt); ok {
			names = append(names, base)
		}
	}
	slices.Sort(names)
	return names, nil
}

// Remove deletes a shipped segment.
func (s *Spool) Remove(name string) error {
	p := s.path(name + sealedExt)
	info, err := os.Stat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat spool segment: %w", err)
	}
	if err := os.Remove(p); err != nil {
		return fmt.Errorf("remove spool segment: %w", err)
	}
	s.mu.Lock()
	s.size -= info.Size()
	s.mu.Unlock()
	return nil
}

// Depth returns the number of sealed segments and the spool's bytes.
func (s *Spool) Depth() (segments int, size int64, err error) {
	names, err := s.sealed()
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(names), s.size, err
}

// Close seals the open segment.
func (s *Spool) Close() error { return s.Seal() }

// Read splits a segment into records, skipping empty lines and a last
// line with no newline: a write the process did not finish.
func Read(b []byte) [][]byte {
	var out [][]byte
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), len(b)+1)
	complete := len(b) > 0 && b[len(b)-1] == '\n'
	for sc.Scan() {
		out = append(out, slices.Clone(sc.Bytes()))
	}
	if !complete && len(out) > 0 {
		out = out[:len(out)-1]
	}
	return slices.DeleteFunc(out, func(r []byte) bool { return len(r) == 0 })
}

// syncDir makes a rename durable.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: the spool's own directory.
	if err != nil {
		return fmt.Errorf("open spool directory: %w", err)
	}
	defer d.Close() //nolint:errcheck // Read-only; Sync reports the error that matters.
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync spool directory: %w", err)
	}
	return nil
}
