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
	schema   prometheus.Gauge
	rules    prometheus.Gauge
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
	m.schema = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "airlock_edge_snapshot_schema",
		Help: "The schema version of the snapshot in use: 1 (no policy: the control plane is older than the edge), 2, or 0 for none.",
	})
	m.rules = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "airlock_edge_policy_rules",
		Help: "Rules in the policy the edge enforces; 0 when no policy is in force.",
	})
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
	for _, c := range []prometheus.Collector{m.fetches, m.index, m.revision, m.schema, m.rules, contact} {
		if err := reg.Register(c); err != nil {
			return nil, fmt.Errorf("register snapshot metrics: %w", err)
		}
	}
	return m, nil
}
