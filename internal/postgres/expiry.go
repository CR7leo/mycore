package postgres

import (
	"context"
	"database/sql"
	"encoding/hex"
	"time"

	"smsc.local/centre/internal/smsc"
)

func finish(tx *sql.Tx, mid, state string, status byte, now time.Time, ttl time.Duration) error {
	_, err := tx.Exec("UPDATE smsc_message SET state=$2,active=NULL,memory_full=false WHERE id=$1", mid, state)
	if err != nil {
		return err
	}
	tail := append(smsc.Timestamp(now), status)
	_, err = tx.Exec(`INSERT INTO smsc_message(home,owner,origin,recipient,sc,mt,routes,return_routes,accepted,expires,due,parent)
 SELECT home,owner,sc,origin,sc,report_prefix||$2,return_routes,routes,$3,$4,$3,id
 FROM smsc_message WHERE id=$1 AND report_prefix<>'' ON CONFLICT(parent) DO NOTHING`, mid, hex.EncodeToString(tail), now, now.Add(ttl))
	return err
}

// Expire in short, independently locked batches. The report and terminal state
// commit together even when several instances drain the same expiry backlog.
func (c *Store) Expire(ctx context.Context) error {
	for ctx.Err() == nil {
		var now time.Time
		if err := c.db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return err
		}
		var changed int
		err := c.db.QueryRowContext(ctx, `WITH batch AS (
   SELECT id FROM smsc_message WHERE state IN ('queued','retry_pending') AND expires<=$1
   ORDER BY expires,id LIMIT 128 FOR UPDATE SKIP LOCKED
  ), expired AS (
   UPDATE smsc_message m SET state='expired',active=NULL,memory_full=false FROM batch
   WHERE m.id=batch.id RETURNING m.*
  ), reports AS (
   INSERT INTO smsc_message(home,owner,origin,recipient,sc,mt,routes,return_routes,accepted,expires,due,parent)
   SELECT home,owner,sc,origin,sc,report_prefix||$2,return_routes,routes,$1,$3,$1,id
   FROM expired WHERE report_prefix<>'' ON CONFLICT(parent) DO NOTHING
  ) SELECT count(*) FROM expired`, now, hex.EncodeToString(append(smsc.Timestamp(now), 0x46)), now.Add(c.validity)).Scan(&changed)
		if err != nil || changed < 128 {
			return err
		}
	}
	return ctx.Err()
}
