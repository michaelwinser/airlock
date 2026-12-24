package shipper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"time"

	"github.com/michaelwinser/airlock/internal/shared/obs"
)

// cacheResult is what the engine's access log says about one request: a
// miss if the engine fetched upstream while serving it.
type cacheResult struct {
	requestID string
	miss      bool
}

// engineRecord is the part of an engine access-log line the shipper uses
// (docs/engine.md). A request's "upstream" records, if any, come before
// its "request" record.
type engineRecord struct {
	Event     string `json:"event"`
	RequestID string `json:"request_id"`
}

// maxEngineLine bounds one access-log line; longer ones are skipped.
const maxEngineLine = 64 << 10

// upstreamTTL bounds how long an upstream record waits for its request
// record before it is forgotten.
const upstreamTTL = 10 * time.Minute

// follower reads the engine's access log as it grows. It starts at the
// end of the file (earlier requests are not this process's), and starts
// over when the file is replaced or truncated (rotation).
type follower struct {
	path string
	poll time.Duration
	log  *slog.Logger
	now  func() time.Time
	emit func(cacheResult)

	upstream map[string]time.Time // request IDs with upstream records, by when seen
}

func (f *follower) run(ctx context.Context) {
	f.upstream = map[string]time.Time{}
	fromStart := false
	warned := false
	for ctx.Err() == nil {
		file, err := os.Open(f.path)
		if err != nil {
			if !warned {
				level := slog.LevelWarn
				if errors.Is(err, fs.ErrNotExist) {
					level = slog.LevelInfo // The engine creates it on its first request.
				}
				f.log.Log(ctx, level, "engine access log not readable yet; cache hits are recorded as unknown",
					obs.KeyFile, f.path, obs.KeyErr, err)
				warned = true
			}
			fromStart = true // A file that appears later is read from its start.
			sleep(ctx, f.poll)
			continue
		}
		warned = false
		f.follow(ctx, file, fromStart)
		_ = file.Close() // Read-only: nothing to lose.
		fromStart = true
	}
}

// follow reads file until it is replaced, truncated or ctx is done.
func (f *follower) follow(ctx context.Context, file *os.File, fromStart bool) {
	offset := int64(0)
	if !fromStart {
		end, err := file.Seek(0, io.SeekEnd)
		if err != nil {
			return
		}
		offset = end
	}
	r := bufio.NewReaderSize(file, 64<<10)
	var partial []byte
	for ctx.Err() == nil {
		line, err := r.ReadSlice('\n')
		offset += int64(len(line))
		switch {
		case err == nil:
			if len(partial)+len(line) <= maxEngineLine {
				f.handle(append(partial, line...))
			}
			partial = partial[:0]
		case errors.Is(err, bufio.ErrBufferFull):
			partial = appendBounded(partial, line)
		case errors.Is(err, io.EOF):
			partial = appendBounded(partial, line)
			if f.rotated(file, offset) {
				return
			}
			f.expire()
			sleep(ctx, f.poll)
		default:
			f.log.WarnContext(ctx, "engine access log read failed", obs.KeyFile, f.path, obs.KeyErr, err)
			return
		}
	}
}

func appendBounded(partial, line []byte) []byte {
	if len(partial)+len(line) > maxEngineLine {
		return partial[:0]
	}
	return append(partial, line...)
}

// rotated reports whether the path now names another file, or the file
// is shorter than what was read.
func (f *follower) rotated(file *os.File, offset int64) bool {
	cur, err := file.Stat()
	if err != nil {
		return true
	}
	named, err := os.Stat(f.path)
	if err != nil {
		return false // Being replaced: keep reading the old file until the new one appears.
	}
	return !os.SameFile(cur, named) || cur.Size() < offset
}

func (f *follower) handle(line []byte) {
	var rec engineRecord
	if err := json.Unmarshal(bytes.TrimSpace(line), &rec); err != nil || rec.RequestID == "" {
		return
	}
	switch rec.Event {
	case "upstream":
		f.upstream[rec.RequestID] = f.now()
	case "request":
		_, miss := f.upstream[rec.RequestID]
		delete(f.upstream, rec.RequestID)
		f.emit(cacheResult{requestID: rec.RequestID, miss: miss})
	}
}

func (f *follower) expire() {
	cutoff := f.now().Add(-upstreamTTL)
	for id, at := range f.upstream {
		if at.Before(cutoff) {
			delete(f.upstream, id)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
