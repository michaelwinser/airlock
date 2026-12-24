package snapsync

import (
	"fmt"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type metrics struct {
	fetches  *prometheus.CounterVec
	index    *prometheus.CounterVec
	revision prometheus.Gauge
}

func newMetrics(reg prometheus.Registerer, s *Syncer) (*metrics, error) {
	m := &metrics{
		fetches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "airlock_edge_snapshot_polls_total",
			Help: "Snapshot polls, by result: updated, unchanged, stale or invalid (both refused), or error.",
		}, []string{"result"}),
		index: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "airlock_edge_advisory_index_fetches_total",
			Help: "Advisory index fetches, by result: updated, invalid (refused) or error.",
		}, []string{"result"}),
		revision: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "airlock_edge_snapshot_revision",
			Help: "The revision of the snapshot in use; 0 for none.",
		}),
	}
	contact := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "airlock_edge_snapshot_contact_age_seconds",
		Help: "Seconds since the control plane last answered a snapshot poll; -1 if it never has. Alert when it grows.",
	}, func() float64 {
		last := s.lastOK.Load()
		if last == 0 {
			return -1
		}
		return s.opts.Clock.Now().Sub(time.Unix(0, last)).Seconds()
	})
	for _, r := range []string{resultUpdated, resultUnchanged, resultStale, resultInvalid, resultError} {
		m.fetches.WithLabelValues(r)
	}
	for _, r := range []string{resultUpdated, resultInvalid, resultError} {
		m.index.WithLabelValues(r)
	}
	for _, c := range []prometheus.Collector{m.fetches, m.index, m.revision, contact} {
		if err := reg.Register(c); err != nil {
			return nil, fmt.Errorf("register snapshot metrics: %w", err)
		}
	}
	return m, nil
}
