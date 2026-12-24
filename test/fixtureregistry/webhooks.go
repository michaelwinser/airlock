package fixtureregistry

import (
	"encoding/json"
	"io"
	"net/http"
	"sync"
)

// maxWebhooks bounds what Webhooks keeps; the oldest go first.
const maxWebhooks = 1000

// Webhooks is a webhook receiver for e2e tests and demos, mounted at
// /webhooks/. POST /webhooks/ records the body with its Airlock-Event and
// Airlock-Delivery headers; GET /webhooks/ lists what was received, oldest
// first, as a JSON array of {event, delivery, body}.
type Webhooks struct {
	mu   sync.Mutex
	recv []Received
}

// Received is one recorded webhook.
type Received struct {
	Event    string          `json:"event"`
	Delivery string          `json:"delivery"`
	Body     json.RawMessage `json:"body"`
}

func (h *Webhooks) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil || !json.Valid(b) {
			http.Error(w, "the body is not JSON", http.StatusBadRequest)
			return
		}
		h.mu.Lock()
		h.recv = append(h.recv, Received{Event: r.Header.Get("Airlock-Event"), Delivery: r.Header.Get("Airlock-Delivery"), Body: b})
		if len(h.recv) > maxWebhooks {
			h.recv = h.recv[len(h.recv)-maxWebhooks:]
		}
		h.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case http.MethodGet:
		h.mu.Lock()
		out, err := json.Marshal(append([]Received{}, h.recv...))
		h.mu.Unlock()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out) // Nothing to do about a failed write.
	default:
		http.Error(w, "use GET or POST", http.StatusMethodNotAllowed)
	}
}
