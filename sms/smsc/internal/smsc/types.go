package smsc

import (
	"regexp"
	"time"
)

type Fault string

func (f Fault) Error() string { return string(f) }

const (
	Invalid             Fault = "invalid_request"
	Forbidden           Fault = "forbidden"
	NotFound            Fault = "not_found"
	KeyConflict         Fault = "key_conflict"
	TransactionConflict Fault = "transaction_conflict"
	StaleLease          Fault = "stale_lease"
	InvalidTPDU         Fault = "invalid_tpdu"
	InvalidSC           Fault = "invalid_sc"
	Unsupported         Fault = "unsupported"
)

var identifier = regexp.MustCompile("^[A-Za-z0-9._:-]{1,128}$")

func ValidID(s string) bool { return identifier.MatchString(s) }

// Peer is the authorization scope established by the transport.
type Peer struct {
	Home, Gateway, Domain string
	SCAddress             Address
}

type Submission struct {
	SubmissionKey, SubmitTPDU string
	Sender, SCAddress         Address
}

type Claim struct{ ClaimID string }
type Event struct {
	MessageID, AttemptID, EventID, TransactionID, Domain, Stage, Reason string
	Version                                                             int64
	OccurredAt                                                          time.Time
	Cause                                                               *int
}

type Reachability struct {
	Subscriber            Address
	Domain, State, Reason string
	Version               int64
	ValidUntil            time.Time
}

type Lookup struct {
	Sender                              Address
	SubmissionKey, MessageID, AttemptID string
}

type Accepted struct {
	MessageID  string    `json:"messageId"`
	AcceptedAt time.Time `json:"acceptedAt"`
}

type Receipt struct {
	Disposition string `json:"disposition"`
}

type Assignment struct {
	MessageID  string  `json:"messageId"`
	RoundID    string  `json:"roundId"`
	AttemptID  string  `json:"attemptId"`
	GatewayID  string  `json:"gatewayId"`
	Domain     string  `json:"domain"`
	Recipient  Address `json:"recipient"`
	SCAddress  Address `json:"scAddress"`
	MTTPDU     string  `json:"mtTpdu"`
	ExpiresAt  string  `json:"expiresAt"`
	LeaseUntil string  `json:"leaseUntil"`
	Action     string  `json:"action"`
	Version    int64   `json:"version"`
}

// Record is the authorized accounting view. It deliberately exposes no addresses or payloads.
type Record struct {
	MessageID  string          `json:"messageId"`
	AcceptedAt string          `json:"acceptedAt"`
	State      string          `json:"state"`
	ReportID   *string         `json:"reportId"`
	Attempts   []AttemptRecord `json:"attempts"`
}

type AttemptRecord struct {
	AttemptID string        `json:"attemptId"`
	RoundID   string        `json:"roundId"`
	GatewayID string        `json:"gatewayId"`
	Domain    string        `json:"domain"`
	Events    []EventRecord `json:"events"`
}

type EventRecord struct {
	EventID    string `json:"eventId"`
	Version    int64  `json:"version"`
	Stage      string `json:"stage"`
	OccurredAt string `json:"occurredAt"`
	Cause      *int   `json:"cause,omitempty"`
	Reason     string `json:"reason,omitempty"`
}
