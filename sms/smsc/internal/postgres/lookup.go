package postgres

import (
	"database/sql"
	"encoding/json"
	"errors"

	"smsc.local/centre/internal/smsc"
)

func (s *transaction) Lookup(r smsc.Lookup) (smsc.Record, error) {
	where := "m.id=$3"
	args := []any{s.peer.Home, s.peer.Gateway, r.MessageID}
	if r.AttemptID != "" {
		where = "m.id=(SELECT message FROM smsc_attempt WHERE id=$3)"
		args[2] = r.AttemptID
	}
	if r.SubmissionKey != "" {
		where = "m.submission_key=$3 AND m.owner=$2 AND m.origin=$4"
		args[2] = r.SubmissionKey
		args = append(args, addressJSON(r.Sender))
	}
	var record []byte
	err := s.tx.QueryRow(`SELECT jsonb_build_object('messageId',m.id,'acceptedAt',m.accepted,'state',m.state,
 'reportId',(SELECT id FROM smsc_message WHERE parent=m.id),
 'attempts',COALESCE((SELECT jsonb_agg(jsonb_build_object('roundId','r-'||a.id,'attemptId',a.id,
 'gatewayId',a.gateway,'domain',a.domain,'events',COALESCE((SELECT jsonb_agg(
 e.body - ARRAY['messageId','attemptId','domain','transactionId'] ORDER BY e.seq)
 FROM smsc_event e WHERE e.attempt=a.id),'[]'::jsonb)) ORDER BY a.started,a.id)
 FROM smsc_attempt a WHERE a.message=m.id),'[]'::jsonb))
 FROM smsc_message m WHERE m.home=$1 AND (m.owner=$2 OR EXISTS
 (SELECT 1 FROM smsc_attempt a WHERE a.message=m.id AND a.gateway=$2)) AND `+where, args...).Scan(&record)
	if errors.Is(err, sql.ErrNoRows) {
		return smsc.Record{}, smsc.NotFound
	}
	if err != nil {
		return smsc.Record{}, err
	}
	var view smsc.Record
	err = json.Unmarshal(record, &view)
	return view, err
}
