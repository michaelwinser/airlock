package shipper

import "github.com/prometheus/client_golang/prometheus"

type metrics struct {
	events        *prometheus.CounterVec
	failures      prometheus.Counter
	waiting       prometheus.Gauge
	spoolSegments prometheus.Gauge
	spoolBytes    prometheus.Gauge
}

func newMetrics(reg prometheus.Registerer) metrics {
	m := metrics{
		events: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "airlock_edge_events_total",
			Help: "Usage events by what became of them: spooled, shipped (accepted or already recorded), rejected by the control plane, or dropped (spool full or broken).",
		}, []string{"result"}),
		failures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "airlock_edge_ship_failures_total",
			Help: "Deliveries to the control plane that failed and will be retried.",
		}),
		waiting: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "airlock_edge_events_waiting",
			Help: "Events waiting for the engine's access-log record of their request.",
		}),
		spoolSegments: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "airlock_edge_spool_segments",
			Help: "Sealed spool segments not yet accepted by the control plane.",
		}),
		spoolBytes: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "airlock_edge_spool_bytes",
			Help: "Bytes in the spool.",
		}),
	}
	if reg != nil {
		reg.MustRegister(m.events, m.failures, m.waiting, m.spoolSegments, m.spoolBytes)
	}
	return m
}
