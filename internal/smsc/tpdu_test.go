package smsc

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestFrozenTPDU(t *testing.T) {
	path := os.Getenv("SMSC_VECTORS")
	if path == "" {
		path = "../../contract/vectors.json"
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Sender, Recipient Address
		Timestamp         time.Time
		Messages          []struct{ Name, Submit, Deliver string }
	}
	if err = json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	for _, m := range v.Messages {
		d, err := decodeSubmission(m.Submit, v.Sender, v.Timestamp, time.Hour)
		if err != nil || d.mt != m.Deliver || d.recipient != v.Recipient || d.reportPrefix == "" {
			t.Fatalf("%s: %+v %v", m.Name, d, err)
		}
	}
	d, err := decodeSubmission("11230b912120550501f20000000141", v.Sender, v.Timestamp, time.Hour)
	if err != nil || d.expires.Sub(v.Timestamp) != 5*time.Minute {
		t.Fatal("relative TP-VP", err)
	}
	d, err = decodeSubmission("19230b912120550501f20000622120000000000141", v.Sender, v.Timestamp, time.Hour)
	if err != nil || d.expires.Sub(v.Timestamp) != 24*time.Hour {
		t.Fatal("absolute TP-VP", err)
	}
}
