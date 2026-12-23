package gateway

import (
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
)

// metrics are labeled only by ecosystem and outcome (ARCH-OBS-2).
type metrics struct {
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
	logErrs  prometheus.Counter
}

func newMetrics(reg prometheus.Registerer) (*metrics, error) {
	m := &metrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "airlock_edge_gateway_requests_total",
			Help: "Package client requests, by ecosystem and outcome.",
		}, []string{"ecosystem", "outcome"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "airlock_edge_gateway_request_duration_seconds",
			Help:    "Time from request to the end of the response body, by ecosystem.",
			Buckets: []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 10, 30},
		}, []string{"ecosystem"}),
		logErrs: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "airlock_edge_gateway_request_log_errors_total",
			Help: "Request records that could not be written.",
		}),
	}
	for _, c := range []prometheus.Collector{m.requests, m.duration, m.logErrs} {
		if err := reg.Register(c); err != nil {
			return nil, fmt.Errorf("register gateway metrics: %w", err)
		}
	}
	// Pre-create every series so dashboards see zeros, not gaps.
	for _, eco := range append(Ecosystems(), "") {
		m.duration.WithLabelValues(eco)
		for _, o := range Outcomes() {
			m.requests.WithLabelValues(eco, string(o))
		}
	}
	return m, nil
}
