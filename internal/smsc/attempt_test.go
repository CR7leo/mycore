package smsc

import (
	"testing"
	"time"
)

// A late terminal receipt may add evidence, but cannot complete a newer lease.
func TestAttemptFence(t *testing.T) {
	now := time.Unix(1000, 0)
	a := Attempt{ActiveID: "attempt", Version: 2, Now: now, Deadline: now.Add(time.Second)}
	event := Event{AttemptID: "attempt", Version: 1, Stage: "rp_ack", Domain: "nas"}
	late, err := a.Apply(event, "nas")
	if err != nil || !late.SentEvidence || late.BindTransaction || late.NextState != "" || late.Disposition != "recorded" {
		t.Fatalf("late receipt: %+v, %v", late, err)
	}
	event.Version = 2
	a.SentEvidence = late.SentEvidence
	event.Stage = "not_sent"
	if _, err := a.Apply(event, "nas"); err != TransactionConflict {
		t.Fatalf("contradictory event: %v", err)
	}
	event.Stage = "rp_ack"
	ack, err := a.Apply(event, "nas")
	if err != nil || !ack.BindTransaction || ack.NextState != "delivered" {
		t.Fatalf("current receipt: %+v, %v", ack, err)
	}
	a.Now = a.Deadline
	fenced, err := a.Apply(event, "nas")
	if err != nil || fenced.Disposition != "recorded" || fenced.NextState != "" {
		t.Fatalf("expired receipt: %+v, %v", fenced, err)
	}
}
