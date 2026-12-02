package smsc

import (
	"slices"
	"time"
)

// Attempt is the locked snapshot used to evaluate a result. Timestamp comparison
// uses the database clock obtained after taking the message lock.
type Attempt struct {
	ActiveID, State, TransactionID string
	Version                        int64
	Deadline, Now                  time.Time
	SentEvidence                   bool
}

type Transition struct {
	Disposition                               string
	BindTransaction, SentEvidence, MemoryFull bool
	NextState                                 string
	ReportStatus                              byte
}

func (a Attempt) Apply(e Event, domain string) (Transition, error) {
	var t Transition
	if e.Domain != domain || a.TransactionID != "" && a.TransactionID != e.TransactionID {
		return t, TransactionConflict
	}
	if e.Version > a.Version {
		return t, StaleLease
	}
	current := a.ActiveID == e.AttemptID && a.Version == e.Version && a.Now.Before(a.Deadline)
	if current && a.SentEvidence && e.Stage == "not_sent" {
		return t, TransactionConflict
	}
	t.SentEvidence = slices.Contains([]string{"dispatched", "sip_2xx", "cp_ack", "rp_ack", "rp_error"}, e.Stage)
	t.Disposition = "recorded"
	if !current {
		return t, nil
	}
	t.BindTransaction = true
	t.Disposition = "applied"
	switch e.Stage {
	case "rp_ack":
		t.NextState = "delivered"
	case "unknown":
		t.NextState = "unknown"
	case "not_sent", "rp_error":
		t.NextState = "retry_pending"
		if e.Cause != nil {
			t.MemoryFull = *e.Cause == 22
			if slices.Contains([]int{1, 8, 10, 21, 28, 29, 50, 69, 95, 96, 97, 98, 99, 111}, *e.Cause) {
				t.NextState = "failed"
				t.ReportStatus = 0x40
			}
		}
	default:
		if a.State == "unknown" {
			t.Disposition = "recorded"
		}
	}
	return t, nil
}
