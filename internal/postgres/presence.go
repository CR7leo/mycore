package postgres

import (
	"smsc.local/centre/internal/smsc"
)

func (s *transaction) UpdatePresence(r smsc.Reachability, body string) (smsc.Receipt, error) {
	subscriber := addressJSON(r.Subscriber)
	res, err := s.tx.Exec(`INSERT INTO smsc_presence_event(home,gateway,subscriber,version,body) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, s.peer.Home, s.peer.Gateway, subscriber, r.Version, body)
	if err != nil {
		return smsc.Receipt{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var same bool
		err = s.tx.QueryRow("SELECT body=$5::jsonb FROM smsc_presence_event WHERE home=$1 AND gateway=$2 AND subscriber=$3 AND version=$4", s.peer.Home, s.peer.Gateway, subscriber, r.Version, body).Scan(&same)
		if err != nil {
			return smsc.Receipt{}, err
		}
		if !same {
			return smsc.Receipt{}, smsc.KeyConflict
		}
		return smsc.Receipt{Disposition: "duplicate"}, nil
	}
	res, err = s.tx.Exec(`INSERT INTO smsc_presence(home,gateway,subscriber,version,state,valid_until,body) VALUES($1,$2,$3,$4,$5,$6,$7)
 ON CONFLICT(home,gateway,subscriber) DO UPDATE SET version=excluded.version,state=excluded.state,valid_until=excluded.valid_until,body=excluded.body
 WHERE smsc_presence.version<excluded.version`, s.peer.Home, s.peer.Gateway, subscriber, r.Version, r.State, r.ValidUntil, body)
	if err != nil {
		return smsc.Receipt{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return smsc.Receipt{Disposition: "recorded"}, nil
	}
	if r.State == "registered" && r.ValidUntil.After(s.now) {
		_, err = s.tx.Exec(`UPDATE smsc_message SET due=LEAST(due,$4),memory_full=memory_full AND NOT $5
  WHERE home=$1 AND recipient=$2 AND $3=ANY(routes) AND state='retry_pending'`, s.peer.Home, subscriber, s.peer.Gateway, s.now, r.Reason == "memory_available")
	}
	return smsc.Receipt{Disposition: "applied"}, err
}
