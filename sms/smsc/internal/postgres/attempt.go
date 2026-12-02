package postgres

import (
	"database/sql"
	"errors"
	"time"

	"smsc.local/centre/internal/smsc"
)

func (s *transaction) LockAttempt(r smsc.Event) (smsc.Attempt, error) {
	var a smsc.Attempt
	var active, txn sql.NullString
	var version int64
	var deadline time.Time
	var evidence bool
	var state string
	err := s.tx.QueryRow(`SELECT m.active,m.state
 FROM smsc_message m JOIN smsc_attempt a ON a.message=m.id
 WHERE m.home=$1 AND m.id=$2 AND a.id=$3 AND a.gateway=$4 FOR UPDATE OF m`,
		s.peer.Home, r.MessageID, r.AttemptID, s.peer.Gateway).Scan(&active, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return a, smsc.NotFound
	}
	if err != nil {
		return a, err
	}
	// Read lease fields again after acquiring the message lock. A concurrent poll may
	// have renewed the attempt while the join was waiting for this lock.
	err = s.tx.QueryRow("SELECT version,lease,txn,sent_evidence,clock_timestamp() FROM smsc_attempt WHERE id=$1", r.AttemptID).Scan(&version, &deadline, &txn, &evidence, &a.Now)
	if err != nil {
		return a, err
	}

	a.ActiveID, a.State, a.TransactionID = active.String, state, txn.String
	a.Deadline, a.Version, a.SentEvidence = deadline, version, evidence
	return a, nil
}

func (s *transaction) AppendEvent(r smsc.Event, body string) (bool, error) {
	res, err := s.tx.Exec(`INSERT INTO smsc_event(home,gateway,event_id,attempt,body) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, s.peer.Home, s.peer.Gateway, r.EventID, r.AttemptID, body)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var same bool
		err = s.tx.QueryRow("SELECT body=$4::jsonb FROM smsc_event WHERE home=$1 AND gateway=$2 AND event_id=$3", s.peer.Home, s.peer.Gateway, r.EventID, body).Scan(&same)
		if err != nil {
			return false, err
		}
		if !same {
			return false, smsc.KeyConflict
		}
		return false, nil
	}
	return true, nil
}

func (s *transaction) ApplyTransition(r smsc.Event, t smsc.Transition, now time.Time) error {
	// Even stale transport evidence rules out classifying this attempt as never sent.
	if t.SentEvidence || t.BindTransaction {
		_, err := s.tx.Exec("UPDATE smsc_attempt SET sent_evidence=sent_evidence OR $2,txn=CASE WHEN $4 THEN COALESCE(txn,$3) ELSE txn END WHERE id=$1", r.AttemptID, t.SentEvidence, r.TransactionID, t.BindTransaction)
		if err != nil {
			return err
		}
	}
	switch t.NextState {
	case "delivered", "failed":
		return finish(s.tx, r.MessageID, t.NextState, t.ReportStatus, now, s.validity)
	case "unknown":
		_, err := s.tx.Exec("UPDATE smsc_message SET state='unknown' WHERE id=$1", r.MessageID)
		return err
	case "retry_pending":
		_, err := s.tx.Exec("UPDATE smsc_message SET state='retry_pending',active=NULL,memory_full=$2,due=$3 WHERE id=$1", r.MessageID, t.MemoryFull, now.Add(s.retry))
		return err
	default:
		return nil
	}
}
