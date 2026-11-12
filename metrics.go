package noads

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/metrics"
	"github.com/prometheus/client_golang/prometheus"
)

var (
	metricsOnce sync.Once

	blockedRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: "noads",
		Name:      "blocked_count_total",
		Help:      "Counter of requests blocked by noads, by source (\"lists\" for the downloaded lists, else the id of a named list).",
	}, []string{"source"})

	refusedRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: "noads",
		Name:      "refused_count_total",
		Help:      "Counter of blocked requests for a type other than A/AAAA, answered with no records (NODATA). Named refused for compatibility.",
	}, []string{"qclass", "qtype"})

	queryLogDropped = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: "noads",
		Name:      "querylog_dropped_total",
		Help:      "Counter of queries left out of the query log because its writer fell behind.",
	})

	reloadTimestamp = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: plugin.Namespace,
		Subsystem: "noads",
		Name:      "last_update_time_seconds",
		Help:      "Unix time of the last successful data load.",
	})

	// buildDirs tracks active data directories whose last-build.json
	// buildCollector reports on (refcounted across reloads and blocks).
	buildDirs = struct {
		sync.Mutex
		m map[string]int
	}{m: map[string]int{}}
)

func acquireBuildDir(dir string) {
	dir = filepath.Clean(dir)
	buildDirs.Lock()
	defer buildDirs.Unlock()
	wasZero := buildDirs.m[dir] == 0
	buildDirs.m[dir]++
	if wasZero && len(buildDirs.m) > 1 {
		log.Warningf("Multiple blocklist directories configured; build metrics report %s", firstBuildDirLocked())
	}
}

func releaseBuildDir(dir string) {
	dir = filepath.Clean(dir)
	buildDirs.Lock()
	defer buildDirs.Unlock()
	if buildDirs.m[dir] <= 1 {
		delete(buildDirs.m, dir)
		return
	}
	buildDirs.m[dir]--
}

func firstBuildDirLocked() string {
	var first string
	for d := range buildDirs.m {
		if first == "" || d < first {
			first = d
		}
	}
	return first
}

func currentBuildDir() string {
	buildDirs.Lock()
	defer buildDirs.Unlock()
	return firstBuildDirLocked()
}

func registerMetrics() error {
	metricsOnce.Do(func() {
		m := metrics.New(metrics.ListenAddr)
		m.MustRegister(blockedRequests)
		m.MustRegister(refusedRequests)
		m.MustRegister(reloadTimestamp)
		m.MustRegister(queryLogDropped)
		m.MustRegister(buildCollector{})
	})
	return nil
}

func metricDesc(name, help string, labels ...string) *prometheus.Desc {
	return prometheus.NewDesc(prometheus.BuildFQName(plugin.Namespace, "noads", name), help, labels, nil)
}

var (
	buildFinishedDesc = metricDesc("build_finished_time_seconds", "Unix time the last blocklist build finished.")
	buildSuccessDesc  = metricDesc("build_success", "1 if the last blocklist build succeeded, else 0.")
	listEntriesDesc   = metricDesc("list_entries", "Domains taken from a downloaded list in the last build.", "url", "name")
	listUpDesc        = metricDesc("list_up", "1 if the last build downloaded a list or found its cache current, 0 if it failed (stale cache or error).", "url", "name")
	listChangedDesc   = metricDesc("list_changed_time_seconds", "Unix time a downloaded list's content last changed.", "url", "name")
)

// buildCollector reports the builder's last-build.json, read on each scrape
// so it is current without a reload. It reports nothing if the file is
// missing or invalid.
type buildCollector struct{}

func (buildCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{buildFinishedDesc, buildSuccessDesc, listEntriesDesc, listUpDesc, listChangedDesc} {
		ch <- d
	}
}

func (buildCollector) Collect(ch chan<- prometheus.Metric) {
	dir := currentBuildDir()
	if dir == "" {
		return
	}
	var st struct {
		Finished time.Time `json:"finished"`
		OK       bool      `json:"ok"`
		Lists    []struct {
			URL     string    `json:"url"`
			Name    string    `json:"name"`
			Entries int       `json:"entries"`
			Status  string    `json:"status"`
			Changed time.Time `json:"changed"`
		} `json:"lists"`
	}
	data, err := os.ReadFile(filepath.Join(dir, statusFile))
	if err != nil || json.Unmarshal(data, &st) != nil {
		return
	}
	gauge := func(d *prometheus.Desc, v float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, labels...)
	}
	if !st.Finished.IsZero() {
		gauge(buildFinishedDesc, float64(st.Finished.Unix()))
	}
	gauge(buildSuccessDesc, boolFloat(st.OK))
	seen := map[string]bool{} // a duplicate URL would make the scrape fail
	for _, l := range st.Lists {
		if seen[l.URL] {
			continue
		}
		seen[l.URL] = true
		gauge(listEntriesDesc, float64(l.Entries), l.URL, l.Name)
		gauge(listUpDesc, boolFloat(l.Status == "ok" || l.Status == "not_modified"), l.URL, l.Name)
		if !l.Changed.IsZero() {
			gauge(listChangedDesc, float64(l.Changed.Unix()), l.URL, l.Name)
		}
	}
}

func boolFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
