package postgres

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"smsc.local/centre/internal/smsc"
)

func (s *transaction) Claim(key string) (*smsc.Assignment, error) {
	res, err := s.tx.Exec(`INSERT INTO smsc_poll(home,gateway,claim_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, s.peer.Home, s.peer.Gateway, key)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var replay []byte
		err = s.tx.QueryRow(`SELECT CASE WHEN a.id IS NOT NULL THEN jsonb_build_object(
 'messageId',m.id,'attemptId',a.id,'roundId','r-'||a.id,'gatewayId',a.gateway,'domain',a.domain,
 'recipient',m.recipient,'scAddress',m.sc,'mtTpdu',m.mt,'expiresAt',to_char(m.expires AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 'leaseUntil',to_char(p.lease AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'version',p.version,'action',p.action) END
 FROM smsc_poll p LEFT JOIN smsc_attempt a ON a.id=p.attempt LEFT JOIN smsc_message m ON m.id=a.message
 WHERE p.home=$1 AND p.gateway=$2 AND p.claim_id=$3`, s.peer.Home, s.peer.Gateway, key).Scan(&replay)
		if err != nil || replay == nil {
			return nil, err
		}
		var previous smsc.Assignment
		if err := json.Unmarshal(replay, &previous); err != nil {
			return nil, err
		}
		return &previous, nil
	}
	var mid, mt string
	var active sql.NullString
	var dest, sc []byte
	var expires time.Time
	err = s.tx.QueryRow(`SELECT m.id,m.active,m.mt,m.recipient,m.sc,m.expires FROM smsc_ready q JOIN smsc_message m ON m.id=q.message
 LEFT JOIN smsc_attempt a ON a.id=m.active
 WHERE q.home=$1 AND q.gateway=$2 AND q.due<=statement_timestamp() AND m.due<=statement_timestamp() AND (
 (m.state IN ('in_flight','unknown') AND a.gateway=$2)
 OR (m.state IN ('queued','retry_pending') AND NOT m.memory_full AND m.expires>clock_timestamp() AND
 $2=(SELECT g.name FROM unnest(m.routes) WITH ORDINALITY g(name,priority)
 LEFT JOIN smsc_presence p ON p.home=m.home AND p.gateway=g.name AND p.subscriber=m.recipient AND p.valid_until>clock_timestamp()
 WHERE p.state IS DISTINCT FROM 'deregistered' ORDER BY (p.state='registered') IS TRUE DESC,g.priority LIMIT 1)))
 ORDER BY q.due,q.message LIMIT 1 FOR UPDATE OF m SKIP LOCKED`, s.peer.Home, s.peer.Gateway).Scan(&mid, &active, &mt, &dest, &sc, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var aid string
	var version int64
	action := "dispatch"
	lease := s.now.Add(s.lease)
	if active.Valid {
		action = "reconcile"
		aid = active.String
		err = s.tx.QueryRow("UPDATE smsc_attempt SET version=version+1,lease=$2 WHERE id=$1 RETURNING version", aid, lease).Scan(&version)
	} else {
		if expires.Before(lease) {
			lease = expires
		}
		err = s.tx.QueryRow("INSERT INTO smsc_attempt(message,gateway,domain,lease) VALUES($1,$2,$3,$4) RETURNING id,version", mid, s.peer.Gateway, s.peer.Domain, lease).Scan(&aid, &version)
	}
	if err != nil {
		return nil, err
	}
	_, err = s.tx.Exec("UPDATE smsc_message SET active=$2,due=$3,state=CASE WHEN state='unknown' THEN state ELSE 'in_flight' END WHERE id=$1", mid, aid, lease)
	if err != nil {
		return nil, err
	}
	const microUTC = "2006-01-02T15:04:05.000000Z"
	var recipient, centre smsc.Address
	if err = json.Unmarshal(dest, &recipient); err != nil {
		return nil, err
	}
	if err = json.Unmarshal(sc, &centre); err != nil {
		return nil, err
	}
	out := &smsc.Assignment{MessageID: mid, AttemptID: aid, RoundID: "r-" + aid, GatewayID: s.peer.Gateway, Domain: s.peer.Domain,
		Recipient: recipient, SCAddress: centre, MTTPDU: mt, ExpiresAt: expires.UTC().Format(microUTC), LeaseUntil: lease.UTC().Format(microUTC), Action: action, Version: version}
	_, err = s.tx.Exec("UPDATE smsc_poll SET attempt=$4,lease=$5,version=$6,action=$7 WHERE home=$1 AND gateway=$2 AND claim_id=$3", s.peer.Home, s.peer.Gateway, key, aid, lease, version, action)
	return out, err
}
