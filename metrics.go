package noads

import (
	"github.com/coredns/coredns/plugin"
	"github.com/prometheus/client_golang/prometheus"
)

var (
	blockedRequests = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: "noads",
		Name:      "blocked_count_total",
		Help:      "Counter of requests blocked by noads.",
	})

	refusedRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: "noads",
		Name:      "refused_count_total",
		Help:      "Counter of requests served a RcodeRefused by noads.",
	}, []string{"qclass", "qtype"})

	reloadTimestamp = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: plugin.Namespace,
		Subsystem: "noads",
		Name:      "last_update_time_seconds",
		Help:      "Unix time of the last data load operation.",
	}, []string{"isodate"})
)
