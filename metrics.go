package noads

import (
	"sync"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/metrics"
	"github.com/prometheus/client_golang/prometheus"
)

var (
	metricsOnce sync.Once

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

	reloadTimestamp = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: plugin.Namespace,
		Subsystem: "noads",
		Name:      "last_update_time_seconds",
		Help:      "Unix time of the last data load operation.",
	})
)

func registerMetrics(c *caddy.Controller) error {
	metricsOnce.Do(func() {
		m := metrics.New(metrics.ListenAddr)
		m.MustRegister(blockedRequests)
		m.MustRegister(refusedRequests)
		m.MustRegister(reloadTimestamp)
	})
	return nil
}
