package webhook_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/michaelwinser/airlock/internal/cp/connectors"
	"github.com/michaelwinser/airlock/internal/cp/connectors/webhook"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
)

type queued struct{ specs []jobs.Spec }

func (q *queued) Enqueue(_ context.Context, _ jobs.DB, s jobs.Spec) error {
	q.specs = append(q.specs, s)
	return nil
}

func TestDeliver(t *testing.T) {
	t.Parallel()
	var got []*http.Request
	var bodies []string
	status := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, bodies = append(got, r), append(bodies, string(b))
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	q := &queued{}
	s := webhook.New(srv.URL+"/hook?token=x", srv.Client(), q, "airlock-cp/test")
	ev := connectors.Event{ID: "evt_1", Type: "finding.created", Body: json.RawMessage(`{"id":"evt_1"}`)}
	if err := s.Notify(t.Context(), nil, []connectors.Event{ev}); err != nil {
		t.Fatal(err)
	}
	if len(q.specs) != 1 || q.specs[0].Kind != webhook.KindDeliver || q.specs[0].Key != "evt_1" {
		t.Fatalf("queued %+v", q.specs)
	}
	payload, err := json.Marshal(q.specs[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	k := s.Kind()
	if err := k.Handle(t.Context(), jobs.Job{Kind: k.Name, Payload: payload}); err != nil {
		t.Fatal(err)
	}
	r := got[0]
	if r.Method != http.MethodPost || r.URL.RequestURI() != "/hook?token=x" || bodies[0] != `{"id":"evt_1"}` ||
		r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Airlock-Event") != "finding.created" ||
		r.Header.Get("Airlock-Delivery") != "evt_1" || r.Header.Get("User-Agent") != "airlock-cp/test" {
		t.Errorf("request %s %s %v %q", r.Method, r.URL, r.Header, bodies[0])
	}
	for _, status = range []int{http.StatusInternalServerError, http.StatusNotFound, http.StatusFound} {
		if err := k.Handle(t.Context(), jobs.Job{Kind: k.Name, Payload: payload}); err == nil {
			t.Errorf("status %d counted as delivered", status)
		}
	}
	if k.MaxAttempts < 2 || k.Backoff <= 0 {
		t.Errorf("no retries: %+v", k)
	}
}
