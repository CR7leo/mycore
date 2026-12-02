package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

func submitAck(ref int, at time.Time) string {
	t := at.UTC().Format("060102150405") + "00"
	d, _ := hex.DecodeString(t)
	for i, v := range d {
		d[i] = v<<4 | v>>4
	}
	return hex.EncodeToString(append([]byte{3, byte(ref), 0x41, 9, 1, 0}, d...))
}
func (b *bridge) drain(ctx context.Context, results bool) (bool, error) {
	var key, path, token string
	var body []byte
	var input sql.NullString
	err := b.db.QueryRowContext(ctx, `WITH item AS (SELECT id FROM gw_http WHERE home=$1 AND (path='results')=$2 AND NOT done AND due<=statement_timestamp()
 ORDER BY due,id LIMIT 1 FOR UPDATE SKIP LOCKED) UPDATE gw_http q SET token=gen_random_uuid(),due=now()+interval '12 seconds'
 FROM item WHERE q.id=item.id RETURNING q.id,path,payload,token,input_key`, b.cfg.Home, results).Scan(&key, &path, &body, &token, &input)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	status, data, err := b.post(ctx, path, body)
	if err != nil {
		return false, err
	}
	if status != 200 && status != 400 && status != 403 && status != 404 && status != 409 && status != 422 {
		return false, errors.New("centre temporarily unavailable")
	}
	tx, err := b.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var code string
	if status != http.StatusOK {
		var e struct{ Code string }
		if json.Unmarshal(data, &e) != nil || e.Code == "" {
			return false, errors.New("invalid centre error")
		}
		code = e.Code
	} else if path != "submissions" {
		var receipt struct{ Disposition string }
		if json.Unmarshal(data, &receipt) != nil || (receipt.Disposition != "duplicate" && receipt.Disposition != "applied" && receipt.Disposition != "recorded") {
			return false, errors.New("invalid centre receipt")
		}
	}
	res, err := tx.Exec("UPDATE gw_http SET done=true,error=NULLIF($3,''),token=NULL WHERE id=$1 AND token=$2", key, token, code)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return true, nil
	}
	if input.Valid {
		var ref int
		var kind string
		err = tx.QueryRow("SELECT ref,kind FROM gw_input WHERE key=$1", input.String).Scan(&ref, &kind)
		if err != nil {
			return false, err
		}
		var reply string
		if path == "submissions" {
			_, err = tx.Exec("UPDATE gw_mo_budget SET pending=pending-1 WHERE bucket=get_byte(decode($1,'hex'),0)%64", input.String)
			if err != nil {
				return false, err
			}
			if status == 200 {
				var a struct {
					MessageID  string
					AcceptedAt time.Time
				}
				if json.Unmarshal(data, &a) != nil || !identifier.MatchString(a.MessageID) || a.AcceptedAt.IsZero() {
					return false, errors.New("invalid submission acceptance")
				}
				reply = submitAck(ref, a.AcceptedAt)
				_, err = tx.Exec("UPDATE gw_input SET centre_message=$2 WHERE key=$1", input.String, a.MessageID)
				if err != nil {
					return false, err
				}
			} else {
				causes := map[string]byte{"invalid_sc": 1, "invalid_tpdu": 96, "unsupported": 69, "forbidden": 8, "key_conflict": 95}
				cause, ok := causes[code]
				if !ok {
					cause = 38
				}
				reply = hex.EncodeToString([]byte{5, byte(ref), 1, cause})
			}
		} else if kind == "memory" && path == "reachability" {
			if status == 200 {
				reply = hex.EncodeToString([]byte{3, byte(ref)})
			} else {
				reply = hex.EncodeToString([]byte{5, byte(ref), 1, 38})
			}
		}
		if reply != "" {
			if _, err = tx.Exec("UPDATE gw_input SET reply=$2 WHERE key=$1", input.String, reply); err != nil {
				return false, err
			}
			if _, err = tx.Exec("SELECT gw_mo_reply($1,$2)", input.String, reply); err != nil {
				return false, err
			}
		}
	}
	return true, tx.Commit()
}
