package api_test

import (
	"net/http"
	"strings"
	"testing"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
)

func TestEdges(t *testing.T) {
	t.Parallel()
	ids := &identitytest.Fake{Now: t0}
	h := handlerWith(ids)

	e := decode[gen.Edge](t, send(t, h, http.MethodPost, "/v1/edges", `{"name":"edge-us-1"}`), 201)
	if e.Id != "edg_01J00000000000000000000001" || e.Name != "edge-us-1" || !e.CreatedAt.Equal(t0) || e.LastUsedAt != nil {
		t.Errorf("created %+v", e)
	}
	w := send(t, h, http.MethodPost, "/v1/edges/edge-us-1/tokens", "")
	tok := decode[gen.EdgeToken](t, w, 201)
	if !strings.HasPrefix(tok.Id, "tok_") || tok.Edge != "edge-us-1" || !strings.HasPrefix(tok.Token, "alk_edge_") {
		t.Errorf("token %+v", tok)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("token response Cache-Control %q, want no-store", got)
	}
	if _, err := ids.AuthenticateEdge(t.Context(), tok.Token); err != nil {
		t.Errorf("issued token does not authenticate: %v", err)
	}
	list := decode[gen.EdgeList](t, send(t, h, http.MethodGet, "/v1/edges", ""), 200)
	if len(list.Items) != 1 || list.Items[0].Name != "edge-us-1" || list.NextCursor != nil {
		t.Errorf("list %+v", list)
	}

	for name, tc := range map[string]struct {
		method, path, body string
		status             int
		slug               string
	}{
		"duplicate":     {http.MethodPost, "/v1/edges", `{"name":"edge-us-1"}`, 409, "conflict"},
		"invalid":       {http.MethodPost, "/v1/edges", `{"name":"a b"}`, 400, "bad-request"},
		"unknown field": {http.MethodPost, "/v1/edges", `{"name":"e","token":"x"}`, 400, "bad-request"},
		"unknown edge":  {http.MethodPost, "/v1/edges/nope/tokens", "", 404, "not-found"},
		"bad limit":     {http.MethodGet, "/v1/edges?limit=0", "", 400, "bad-request"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			prob := decode[gen.Problem](t, send(t, h, tc.method, tc.path, tc.body), tc.status)
			if prob.Type != api.ProblemBase+tc.slug {
				t.Errorf("problem %s %s, want %s", prob.Type, deref(prob.Detail), tc.slug)
			}
		})
	}
}
