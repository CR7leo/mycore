package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Hold one uncommitted poll receipt so all claim permits are occupied without
// slowing the database or relying on timing alone to infer saturation.
func exerciseAdmission(t *testing.T, h *harness, submit func(string, string) object) {
	tx, err := h.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	_, err = tx.Exec("INSERT INTO smsc_poll(home,gateway,claim_id) VALUES('46088','nas','held')")
	if err != nil {
		t.Fatal(err)
	}
	const capacity = 16
	completed := make(chan error, capacity)
	for i := 0; i < capacity; i++ {
		go func() { _, err := h.request(0, "nas", "claims", object{"claimId": "held"}, 204); completed <- err }()
	}
	metrics := func() string {
		res, err := http.Get("http://" + h.configs[0].MetricsListen + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	until := time.Now().Add(3 * time.Second)
	for !strings.Contains(metrics(), "smsc_claims_in_flight 16\n") {
		if time.Now().After(until) {
			t.Fatal("failed to occupy claim permits")
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.post(0, "nas", "claims", object{"claimId": "overload"}, 503)
	h.post(0, "ims", "submissions", submit("reserved-acceptance", "01230b912120550501f200000141"), 200)
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < capacity; i++ {
		if err = <-completed; err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(metrics(), `smsc_admission_rejected_total{operation="claims"} 1`) {
		t.Fatal("missing overload counter")
	}
	a := h.post(1, "ims", "claims", object{"claimId": "drain-reserved"}, 200)
	h.post(1, "ims", "results", object{"messageId": a["messageId"], "attemptId": a["attemptId"], "transactionId": "admission", "eventId": "admission", "version": a["version"], "domain": "ims", "stage": "rp_ack", "occurredAt": time.Now().UTC()}, 200)
	t.Log("PASS saturation: 16 blocked polls, excess poll receives 503, same replica accepts MO, second replica drains and confirms it")
}
