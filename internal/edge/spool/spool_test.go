package spool_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/michaelwinser/airlock/internal/edge/spool"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

func open(t *testing.T, dir string, maxBytes int64) *spool.Spool {
	t.Helper()
	s, err := spool.Open(spool.Options{Dir: dir, MaxBytes: maxBytes, MaxRecords: 3, IDs: id.NewULID(clocktest.New(time.Unix(1e9, 0)))})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func records(n int) [][]byte {
	var out [][]byte
	for i := range n {
		out = append(out, fmt.Appendf(nil, `{"a":%d}`, i))
	}
	return out
}

func lines(seg spool.Segment) []string {
	var out []string
	for _, r := range seg.Records {
		out = append(out, string(r))
	}
	return out
}

func TestAppendSealShip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := open(t, dir, 1<<20)
	if _, ok, err := s.Oldest(); ok || err != nil {
		t.Fatalf("empty spool has a segment (%v)", err)
	}
	// Seven records fill two segments of three; the seventh stays open
	// until sealed.
	if err := s.Append(records(7)); err != nil {
		t.Fatal(err)
	}
	if n, _, _ := s.Depth(); n != 2 {
		t.Errorf("%d sealed segments, want 2", n)
	}
	if err := s.Seal(); err != nil {
		t.Fatal(err)
	}
	var got []string
	for {
		seg, ok, err := s.Oldest()
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
		got = append(got, lines(seg)...)
		if err := s.Remove(seg.Name); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{`{"a":0}`, `{"a":1}`, `{"a":2}`, `{"a":3}`, `{"a":4}`, `{"a":5}`, `{"a":6}`}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("shipped (-want +got):\n%s", diff)
	}
	if n, size, _ := s.Depth(); n != 0 || size != 0 {
		t.Errorf("after shipping: %d segments, %d bytes", n, size)
	}
	if err := s.Append([][]byte{[]byte("a\nb")}); err == nil {
		t.Error("a record with a newline was accepted")
	}
}

func TestFull(t *testing.T) {
	t.Parallel()
	s := open(t, t.TempDir(), 20)
	if err := s.Append(records(2)); err != nil { // 16 bytes
		t.Fatal(err)
	}
	if err := s.Append(records(1)); !errors.Is(err, spool.ErrFull) {
		t.Errorf("append past MaxBytes: %v, want ErrFull", err)
	}
	_ = s.Seal()
	seg, _, _ := s.Oldest()
	_ = s.Remove(seg.Name)
	if err := s.Append(records(1)); err != nil {
		t.Errorf("append after shipping: %v", err)
	}
}

// TestRestart: a process that stops with an open segment, even mid-line,
// loses only the partial line.
func TestRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := open(t, dir, 1<<20)
	if err := s.Append(records(2)); err != nil {
		t.Fatal(err)
	}
	var openSeg string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".open") {
			openSeg = filepath.Join(dir, e.Name())
		}
	}
	f, err := os.OpenFile(openSeg, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"partial`)
	_ = f.Close()

	again := open(t, dir, 1<<20) // No Close: the process died.
	seg, ok, err := again.Oldest()
	if err != nil || !ok {
		t.Fatalf("no segment after restart (%v)", err)
	}
	if diff := cmp.Diff([]string{`{"a":0}`, `{"a":1}`}, lines(seg)); diff != "" {
		t.Errorf("records after restart (-want +got):\n%s", diff)
	}
	if _, size, _ := again.Depth(); size == 0 {
		t.Error("restarted spool does not count the leftover bytes")
	}
}

func TestRead(t *testing.T) {
	t.Parallel()
	for in, want := range map[string][]string{
		"":          nil,
		"a\n":       {"a"},
		"a\nb":      {"a"},
		"a\n\nb\n":  {"a", "b"},
		"partial":   nil,
		"a\nb\nc\n": {"a", "b", "c"},
	} {
		var got []string
		for _, r := range spool.Read([]byte(in)) {
			got = append(got, string(r))
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("Read(%q) (-want +got):\n%s", in, diff)
		}
	}
}

func FuzzRead(f *testing.F) {
	for _, s := range []string{"", "a\n", "a\nb", "\n\n", "{\"x\":1}\n{\"y\""} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, r := range spool.Read(b) {
			if len(r) == 0 || strings.ContainsRune(string(r), '\n') {
				t.Fatalf("record %q from %q", r, b)
			}
		}
	})
}
