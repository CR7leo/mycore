package main

import (
	"fmt"
	"smsc.local/centre/internal/smsc"
	"strings"
	"testing"
	"time"
)

func exerciseRouting(t *testing.T, h *harness, submit func(string, string) object, bob smsc.Address) {
	const tp = "01230b912120550501f200000141"
	reach := func(gw, state, reason string, v int) object {
		return object{"subscriber": bob, "domain": gw, "state": state, "validUntil": time.Now().UTC().Add(time.Hour), "version": v, "reason": reason}
	}
	event := func(a object, key, stage, gw string) object {
		return object{"messageId": a["messageId"], "attemptId": a["attemptId"], "transactionId": "rp." + a["attemptId"].(string), "eventId": key, "domain": gw, "version": a["version"], "occurredAt": time.Now().UTC(), "stage": stage}
	}
	h.post(0, "nas", "reachability", reach("nas", "deregistered", "deregistration", 2), 200)
	if h.post(1, "nas", "reachability", reach("nas", "registered", "registration", 1), 200)["disposition"] != "recorded" {
		t.Fatal("old presence")
	}
	h.post(0, "ims", "submissions", submit("route", tp), 200)
	h.post(0, "nas", "claims", object{"claimId": "offline"}, 204)
	a := h.post(1, "ims", "claims", object{"claimId": "fallback"}, 200)
	full := event(a, "memory-full", "rp_error", "ims")
	full["cause"] = 22
	h.post(1, "ims", "results", full, 200)
	h.post(0, "ims", "claims", object{"claimId": "blocked"}, 204)
	recovery := reach("ims", "registered", "memory_available", 1)
	h.post(1, "ims", "reachability", recovery, 200)
	if h.post(0, "ims", "reachability", recovery, 200)["disposition"] != "duplicate" {
		t.Fatal("SMMA replay")
	}
	a2 := h.post(0, "ims", "claims", object{"claimId": "smma"}, 200)
	if a["messageId"] != a2["messageId"] || a["attemptId"] == a2["attemptId"] {
		t.Fatal("retry correlation")
	}
	intermediate := event(a2, "transport", "sip_2xx", "ims")
	h.post(0, "ims", "results", intermediate, 200)
	key := object{"messageId": a2["messageId"]}
	if h.post(1, "ims", "lookup", key, 200)["state"] != "in_flight" {
		t.Fatal("transport ack marked delivery")
	}
	fail := event(a2, "permanent", "rp_error", "ims")
	fail["cause"] = 1
	h.post(1, "ims", "results", fail, 200)
	if h.post(0, "ims", "lookup", key, 200)["state"] != "failed" {
		t.Fatal("permanent error")
	}
	// Absolute TP-VP in the past; expiry must create exactly one return report.
	acc := h.post(1, "ims", "submissions", submit("expiry", "39230b912120550501f20000021010000000000141"), 200)
	key = object{"messageId": acc["messageId"]}
	end := time.Now().Add(5 * time.Second)
	for time.Now().Before(end) {
		row := h.post(1, "ims", "lookup", key, 200)
		if row["state"] == "expired" && row["reportId"] != nil {
			sr := h.post(0, "ims", "claims", object{"claimId": "expiry-sr"}, 200)
			if sr["messageId"] != row["reportId"] || !strings.HasSuffix(sr["mtTpdu"].(string), "46") {
				t.Fatal("expired report")
			}
			h.post(0, "ims", "results", event(sr, "expiry-ack", "rp_ack", "ims"), 200)
			t.Log("PASS route fallback, stale registration, memory-full/SMMA, SIP 2xx, permanent failure, timer expiry and status report")
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(fmt.Sprintf("expiry worker failed to finalize %v", key))
}
