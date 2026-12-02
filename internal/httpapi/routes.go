package httpapi

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"smsc.local/centre/internal/smsc"
)

type route func(context.Context, smsc.Peer, []byte) (any, error)

func endpoint[T, R any](required, optional string, valid func(T, map[string]json.RawMessage) bool, invoke func(context.Context, smsc.Peer, T, string) (R, error)) route {
	must, may := strings.Fields(required), strings.Fields(optional)
	return func(ctx context.Context, p smsc.Peer, body []byte) (any, error) {
		var fields map[string]json.RawMessage
		if json.Unmarshal(body, &fields) != nil || fields == nil {
			return nil, smsc.Invalid
		}
		for _, k := range must {
			if fields[k] == nil {
				return nil, smsc.Invalid
			}
		}
		for k, v := range fields {
			if (!slices.Contains(must, k) && !slices.Contains(may, k)) || string(v) == "null" {
				return nil, smsc.Invalid
			}
		}
		var cmd T
		if json.Unmarshal(body, &cmd) != nil || !valid(cmd, fields) {
			return nil, smsc.Invalid
		}
		return invoke(ctx, p, cmd, string(body))
	}
}

type bodyFields = map[string]json.RawMessage

func validEvent(e smsc.Event, f bodyFields) bool {
	if !smsc.ValidID(e.MessageID) || !smsc.ValidID(e.AttemptID) || !smsc.ValidID(e.EventID) || !smsc.ValidID(e.TransactionID) || e.Version < 1 {
		return false
	}
	if e.Domain != "ims" && e.Domain != "nas" {
		return false
	}
	if (e.Cause != nil) != (e.Stage == "rp_error") || e.Cause != nil && (*e.Cause < 0 || *e.Cause > 127) {
		return false
	}
	if (f["reason"] != nil) != (e.Stage == "not_sent" || e.Stage == "unknown") {
		return false
	}
	switch e.Stage {
	case "unknown", "not_sent":
		return slices.Contains([]string{"unreachable", "transport_failure", "timeout", "restart", "reconciliation"}, e.Reason)
	case "sip_2xx":
		return e.Domain == "ims"
	case "cp_ack":
		return e.Domain == "nas"
	case "dispatched", "http_2xx", "rp_ack", "rp_error":
		return true
	default:
		return false
	}
}

func validLookup(q smsc.Lookup, f bodyFields) bool {
	switch {
	case len(f) == 1 && f["messageId"] != nil:
		return smsc.ValidID(q.MessageID)
	case len(f) == 1 && f["attemptId"] != nil:
		return smsc.ValidID(q.AttemptID)
	case len(f) == 2 && f["sender"] != nil:
		return smsc.ValidID(q.SubmissionKey)
	default:
		return false
	}
}

func routes(s *smsc.Service) map[string]route {
	return map[string]route{
		"submissions": endpoint("submissionKey sender scAddress submitTpdu", "", func(r smsc.Submission, _ bodyFields) bool { return smsc.ValidID(r.SubmissionKey) }, s.Submit),
		"claims": endpoint("claimId", "", func(r smsc.Claim, _ bodyFields) bool { return smsc.ValidID(r.ClaimID) }, func(ctx context.Context, p smsc.Peer, r smsc.Claim, _ string) (any, error) {
			a, err := s.Claim(ctx, p, r)
			if a == nil {
				return nil, err
			}
			return a, err
		}),
		"results": endpoint("messageId attemptId eventId version domain transactionId stage occurredAt", "cause reason", validEvent, s.Report),
		"reachability": endpoint("subscriber domain version state validUntil reason", "", func(r smsc.Reachability, _ bodyFields) bool {
			return r.Version >= 1 && (r.Domain == "ims" || r.Domain == "nas") && slices.Contains([]string{"registered", "deregistered", "unknown"}, r.State) && slices.Contains([]string{"registration", "deregistration", "memory_available", "reconciliation"}, r.Reason)
		}, s.Reachability),
		"lookup": endpoint("", "submissionKey sender messageId attemptId", validLookup, func(ctx context.Context, p smsc.Peer, r smsc.Lookup, _ string) (smsc.Record, error) {
			return s.Lookup(ctx, p, r)
		}),
	}
}
