package postgres

import (
	"database/sql"
	"errors"
	"time"

	"github.com/lib/pq"

	"smsc.local/centre/internal/smsc"
)

func (s *transaction) PriorSubmission(r smsc.Submission, body string) (*smsc.Accepted, error) {
	var id string
	var t time.Time
	var same bool
	err := s.tx.QueryRow(`SELECT id,accepted,submission=$5::jsonb FROM smsc_message
 WHERE home=$1 AND owner=$2 AND origin=$3 AND submission_key=$4`, s.peer.Home, s.peer.Gateway, addressJSON(r.Sender), r.SubmissionKey, body).Scan(&id, &t, &same)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !same {
		return nil, smsc.KeyConflict
	}
	return &smsc.Accepted{MessageID: id, AcceptedAt: t.UTC()}, nil
}

func (s *transaction) Enqueue(r smsc.Submission, body string, d smsc.Outgoing) (*smsc.Accepted, error) {
	var id string
	err := s.tx.QueryRow(`INSERT INTO smsc_message(home,owner,origin,submission_key,submission,recipient,sc,mt,routes,return_routes,accepted,expires,due,report_prefix)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$11,$13)
 ON CONFLICT(home,owner,origin,submission_key) DO NOTHING RETURNING id`, s.peer.Home, s.peer.Gateway, addressJSON(r.Sender), r.SubmissionKey, body, addressJSON(d.Recipient), addressJSON(r.SCAddress), d.TPDU, pq.Array(d.Routes), pq.Array(d.ReturnRoutes), s.now, d.Expires, d.ReportPrefix).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return s.PriorSubmission(r, body)
	}
	if err != nil {
		return nil, err
	}
	return &smsc.Accepted{MessageID: id, AcceptedAt: s.now}, nil
}
