package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

type address struct {
	Digits   string
	TON, NPI int
}
type assignment struct {
	MessageID, RoundID, AttemptID, GatewayID, Domain, Action, MTTPDU string
	Recipient, SCAddress                                             address
	Version                                                          int64
	LeaseUntil, ExpiresAt                                            time.Time
}

func (b *bridge) check(a assignment) error {
	if !identifier.MatchString(a.MessageID) || !identifier.MatchString(a.RoundID) || !identifier.MatchString(a.AttemptID) || a.Version < 1 ||
		a.GatewayID != b.cfg.Gateway || a.Domain != "ims" || (a.Action != "dispatch" && a.Action != "reconcile") ||
		a.LeaseUntil.IsZero() || a.ExpiresAt.IsZero() || a.SCAddress != (address{b.cfg.SCNumber, 1, 1}) ||
		a.Recipient.TON != 1 || a.Recipient.NPI != 1 || !number.MatchString(a.Recipient.Digits) {
		return errors.New("invalid IMS assignment")
	}
	mt, err := hex.DecodeString(a.MTTPDU)
	if err != nil || len(mt) == 0 || len(mt) > 255 {
		return errors.New("invalid MT TPDU")
	}
	return nil
}
func rpData(ref int, sc, tp string) string {
	if len(sc)%2 != 0 {
		sc += "f"
	}
	digits, _ := hex.DecodeString(sc)
	for i, v := range digits {
		digits[i] = v>>4 | v<<4
	}
	b := append([]byte{1, byte(ref), byte(len(digits) + 1), 0x91}, digits...)
	mt, _ := hex.DecodeString(tp)
	return hex.EncodeToString(append(append(b, 0, byte(len(mt))), mt...))
}
func (b *bridge) claim(ctx context.Context, slot string) (bool, error) {
	if _, err := b.db.ExecContext(ctx, "INSERT INTO gw_poll(slot) VALUES($1) ON CONFLICT DO NOTHING", slot); err != nil {
		return false, err
	}
	var poll string
	if err := b.db.QueryRowContext(ctx, "SELECT poll_id FROM gw_poll WHERE slot=$1", slot).Scan(&poll); err != nil {
		return false, err
	}
	body, _ := json.Marshal(map[string]string{"claimId": poll})
	status, data, err := b.post(ctx, "claims", body)
	if err != nil {
		return false, err
	}
	if status != 200 && status != http.StatusNoContent {
		return false, errors.New("claim service unavailable")
	}
	tx, err := b.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec("UPDATE gw_poll SET poll_id=gen_random_uuid() WHERE slot=$1 AND poll_id=$2", slot, poll)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	if status == 204 {
		return false, tx.Commit()
	}
	var a assignment
	if err = json.Unmarshal(data, &a); err != nil {
		return false, err
	}
	if err = b.check(a); err != nil {
		return false, err
	}
	if err = b.persist(tx, a); err != nil {
		return false, err
	}
	return true, tx.Commit()
}
func (b *bridge) persist(tx *sql.Tx, a assignment) error {
	num := "+" + a.Recipient.Digits
	cid := a.AttemptID + "@" + b.cfg.CallDomain
	// Serialize only workers handling the same attempt, including a delayed first claim.
	if _, err := tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended($1,3))", a.AttemptID); err != nil {
		return err
	}
	var version int64
	var state, mid, originalNum string
	var outcome sql.NullString
	err := tx.QueryRow("SELECT version,state,outcome,message,number FROM gw_sip WHERE attempt=$1 FOR UPDATE", a.AttemptID).Scan(&version, &state, &outcome, &mid, &originalNum)
	if err == nil {
		if mid != a.MessageID || num != originalNum {
			return errors.New("attempt identity changed")
		}
		if version >= a.Version {
			return nil
		}
		if a.Action != "reconcile" {
			return errors.New("unexpected redispatch")
		}
		_, err = tx.Exec("UPDATE gw_sip SET version=$2,deadline=$3 WHERE attempt=$1", a.AttemptID, a.Version, a.LeaseUntil)
		if err != nil {
			return err
		}
		if state == "ready" {
			return b.unsent(tx, cid)
		}
		if outcome.Valid {
			_, err = tx.Exec("SELECT gw_event(j,outcome,observed_at,CASE WHEN outcome='not_sent' THEN 'unreachable' END,cause) FROM gw_sip j WHERE callid=$1", cid)
		} else {
			_, err = tx.Exec("SELECT gw_event(j,'unknown',now(),'reconciliation') FROM gw_sip j WHERE callid=$1", cid)
		}
		return err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = tx.Exec(`INSERT INTO gw_sip(callid,home,number,body,message,attempt,version,deadline,state)
 VALUES($1,$2,$3,'',$4,$5,$6,LEAST($7::timestamptz,$8::timestamptz),'ready')`, cid, b.cfg.Home, num, a.MessageID, a.AttemptID, a.Version, a.LeaseUntil, a.ExpiresAt)
	if err != nil {
		return err
	}
	if a.Action == "reconcile" || time.Until(a.LeaseUntil) <= 0 || time.Until(a.ExpiresAt) <= 0 {
		return b.unsent(tx, cid)
	}
	if _, err = tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended($1,4))", num); err != nil {
		return err
	}
	var ref int
	err = tx.QueryRow(`WITH free AS (SELECT n FROM generate_series(0,255) n LEFT JOIN gw_reference r
 ON r.home=$1 AND r.number=$2 AND r.ref=n WHERE r.ref IS NULL OR r.reusable_at<=now()
 ORDER BY (r.ref IS NOT NULL),r.reusable_at,n LIMIT 1)
 INSERT INTO gw_reference(home,number,ref,callid) SELECT $1,$2,n,$3 FROM free
 ON CONFLICT(home,number,ref) DO UPDATE SET callid=excluded.callid,reusable_at='infinity',generation=gw_reference.generation+1
 RETURNING ref`, b.cfg.Home, num, cid).Scan(&ref)
	if errors.Is(err, sql.ErrNoRows) {
		return b.unsent(tx, cid)
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec("UPDATE gw_sip SET ref=$2,body=$3 WHERE callid=$1", cid, ref, rpData(ref, b.cfg.SCNumber, strings.ToLower(a.MTTPDU)))
	return err
}
func (b *bridge) unsent(tx *sql.Tx, cid string) error {
	_, err := tx.Exec("SELECT gw_unsent($1)", cid)
	return err
}
