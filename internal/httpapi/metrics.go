package httpapi

import (
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// Fixed dimensions keep identifiers and payloads out of telemetry.
var bounds = [...]time.Duration{time.Millisecond, 5 * time.Millisecond, 10 * time.Millisecond, 25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 500 * time.Millisecond, time.Second}

type counters struct {
	buckets             [len(bounds) + 1]atomic.Uint64
	micros              atomic.Uint64
	busy, empty, failed atomic.Uint64
}

type observed struct {
	http.ResponseWriter
	status int
}

func (w *observed) WriteHeader(status int) { w.status = status; w.ResponseWriter.WriteHeader(status) }
func (m *counters) observe(d time.Duration, code int) {
	i := 0
	for i < len(bounds) && d > bounds[i] {
		i++
	}
	m.buckets[i].Add(1)
	m.micros.Add(uint64(d.Microseconds()))
	if code == 204 {
		m.empty.Add(1)
	}
	if code >= 400 {
		m.failed.Add(1)
	}
}

func (c *Handler) metrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" || r.URL.Path != "/metrics" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	for op, m := range c.stats {
		var total uint64
		for i := range m.buckets {
			total += m.buckets[i].Load()
			le := "+Inf"
			if i < len(bounds) {
				le = fmt.Sprint(bounds[i].Seconds())
			}
			fmt.Fprintf(w, "smsc_request_seconds_bucket{operation=%q,le=%q} %d\n", op, le, total)
		}
		fmt.Fprintf(w, "smsc_request_seconds_count{operation=%q} %d\nsmsc_request_seconds_sum{operation=%q} %.6f\n", op, total, op, float64(m.micros.Load())/1e6)
		fmt.Fprintf(w, "smsc_errors_total{operation=%q} %d\nsmsc_admission_rejected_total{operation=%q} %d\n", op, m.failed.Load(), op, m.busy.Load())
	}
	fmt.Fprintf(w, "smsc_empty_polls_total %d\n", c.stats["claims"].empty.Load())
	db := c.dbStats()
	fmt.Fprintf(w, "smsc_claims_in_flight %d\nsmsc_requests_in_flight %d\n", len(c.polls), len(c.requests))
	fmt.Fprintf(w, "smsc_db_connections_in_use %d\nsmsc_db_wait_total %d\nsmsc_db_wait_seconds_total %f\n", db.InUse, db.WaitCount, db.WaitDuration.Seconds())
}

func (c *Handler) Monitor() (func(), error) {
	if c.config.MetricsListen == "" {
		return func() {}, nil
	}
	addr, err := net.ResolveTCPAddr("tcp", c.config.MetricsListen)
	if err != nil {
		return nil, err
	}
	if !addr.IP.IsLoopback() {
		return nil, fmt.Errorf("metrics listener requires a loopback address")
	}
	l, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: http.HandlerFunc(c.metrics), ReadHeaderTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second}
	go srv.Serve(l)
	return func() { _ = srv.Close() }, nil
}
