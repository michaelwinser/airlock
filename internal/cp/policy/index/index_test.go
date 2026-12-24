package index_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/michaelwinser/airlock/internal/cp/policy/index"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

type source []struct {
	pkg string
	a   snapshot.IndexedAdvisory
}

func (s source) IndexAdvisories(_ context.Context, fn func(string, snapshot.IndexedAdvisory) error) error {
	for _, e := range s {
		if err := fn(e.pkg, e.a); err != nil {
			return err
		}
	}
	return nil
}

type store struct{ bodies [][]byte }

func (s *store) PutAdvisoryIndex(_ context.Context, body []byte) (string, bool, error) {
	isNew := len(s.bodies) == 0 || string(s.bodies[len(s.bodies)-1]) != string(body)
	s.bodies = append(s.bodies, body)
	return "d", isNew, nil
}

func TestBuild(t *testing.T) {
	src := source{
		{"pkg:npm/a", snapshot.IndexedAdvisory{ID: "MAL-1", Severity: "critical"}},
		{"pkg:npm/b", snapshot.IndexedAdvisory{ID: "MAL-2", Severity: "critical"}},
		{"pkg:npm/a", snapshot.IndexedAdvisory{ID: "MAL-3", Severity: "low"}},
	}
	st := &store{}
	x := index.New(src, st, nil, slog.New(slog.DiscardHandler))
	for range 2 {
		if err := x.Build(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(st.bodies) != 2 || string(st.bodies[0]) != string(st.bodies[1]) {
		t.Fatalf("two builds of the same advisories differ:\n%s\n%s", st.bodies[0], st.bodies[1])
	}
	var idx snapshot.AdvisoryIndex
	if err := json.Unmarshal(st.bodies[0], &idx); err != nil {
		t.Fatal(err)
	}
	if idx.Schema != snapshot.AdvisorySchema || len(idx.Packages["pkg:npm/a"]) != 2 || len(idx.Packages["pkg:npm/b"]) != 1 {
		t.Errorf("index %+v", idx)
	}
}
