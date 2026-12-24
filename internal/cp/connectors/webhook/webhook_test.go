package webhook_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/connectors"
	"github.com/michaelwinser/airlock/internal/cp/connectors/webhook"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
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
	clk := clocktest.New(time.Unix(1614265330, 0))
	s := webhook.New([]webhook.Endpoint{{Name: webhook.Default, URL: srv.URL + "/hook?token=x"}}, srv.Client(), q, "airlock-cp/test", clk)
	ev := connectors.Event{ID: "evt_1", Type: "finding.created", Body: json.RawMessage(`{"id":"evt_1"}`)}
	if err := s.Notify(t.Context(), nil, []connectors.Event{ev}); err != nil {
		t.Fatal(err)
	}
	if len(q.specs) != 1 || q.specs[0].Kind != webhook.KindDeliver || q.specs[0].Key != "evt_1 default" {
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
		r.Header.Get("Airlock-Delivery") != "evt_1" || r.Header.Get("User-Agent") != "airlock-cp/test" ||
		r.Header.Get("webhook-id") != "evt_1" || r.Header.Get("webhook-signature") != "" {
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

// TestEndpoints: each endpoint gets the events it wants, signed with its
// own key; a delivery queued before M7 goes to the default endpoint, and
// one for an endpoint no longer configured fails, so it is kept.
func TestEndpoints(t *testing.T) {
	t.Parallel()
	got := map[string][]*http.Request{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got[r.URL.Path] = append(got[r.URL.Path], r)
	}))
	t.Cleanup(srv.Close)
	key, err := connectors.ParseWebhookSecret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
	if err != nil {
		t.Fatal(err)
	}
	q := &queued{}
	clk := clocktest.New(time.Unix(1614265330, 0))
	s := webhook.New([]webhook.Endpoint{
		{Name: webhook.Default, URL: srv.URL + "/all"},
		{Name: "sec", URL: srv.URL + "/sec", Key: key, Events: []string{"finding.*", "waiver.expired"}},
	}, srv.Client(), q, "t", clk)
	events := []connectors.Event{
		{ID: "evt_1", Type: "finding.created", Body: json.RawMessage(`{"test":2432232314}`)},
		{ID: "evt_2", Type: "waiver.added", Body: json.RawMessage(`{}`)},
		{ID: "evt_3", Type: "waiver.expired", Body: json.RawMessage(`{}`)},
	}
	if err := s.Notify(t.Context(), nil, events); err != nil {
		t.Fatal(err)
	}
	var keys []string
	k := s.Kind()
	for _, spec := range q.specs {
		keys = append(keys, spec.Key)
		b, _ := json.Marshal(spec.Payload)
		if err := k.Handle(t.Context(), jobs.Job{Kind: k.Name, Payload: b}); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"evt_1 default", "evt_1 sec", "evt_2 default", "evt_3 default", "evt_3 sec"}
	if len(keys) != len(want) {
		t.Fatalf("queued %v, want %v", keys, want)
	}
	for i := range want {
		if keys[i] != want[i] {
			t.Fatalf("queued %v, want %v", keys, want)
		}
	}
	r := got["/sec"][0]
	if r.Header.Get("webhook-id") != "evt_1" || r.Header.Get("webhook-timestamp") != "1614265330" ||
		r.Header.Get("webhook-signature") != webhook.Sign(key, "evt_1", clk.Now(), []byte(`{"test":2432232314}`)) {
		t.Errorf("signed headers %v", r.Header)
	}
	if h := got["/all"][0].Header; h.Get("webhook-signature") != "" || h.Get("webhook-timestamp") != "" {
		t.Errorf("unsigned endpoint got %v", h)
	}
	old := []byte(`{"event":{"id":"evt_0","type":"finding.created","body":{}}}`)
	if err := k.Handle(t.Context(), jobs.Job{Kind: k.Name, Payload: old}); err != nil || len(got["/all"]) != 4 {
		t.Errorf("pre-M7 delivery: %v, %d to default", err, len(got["/all"]))
	}
	gone := []byte(`{"event":{"id":"evt_9","type":"finding.created","body":{}},"endpoint":"removed"}`)
	if err := k.Handle(t.Context(), jobs.Job{Kind: k.Name, Payload: gone}); err == nil {
		t.Error("delivery to a removed endpoint counted as delivered")
	}
}

func TestWants(t *testing.T) {
	t.Parallel()
	e := webhook.Endpoint{Events: []string{"finding.*", "waiver.expired"}}
	for typ, want := range map[string]bool{"finding.created": true, "waiver.expired": true, "waiver.added": false, "decision.changed": false} {
		if e.Wants(typ) != want {
			t.Errorf("Wants(%s) = %v", typ, !want)
		}
	}
	if !(webhook.Endpoint{}).Wants("anything") || !(webhook.Endpoint{Events: []string{"*"}}).Wants("x.y") {
		t.Error("an endpoint without filters, or with *, wants everything")
	}
}
