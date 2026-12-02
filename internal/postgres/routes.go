package postgres

import (
	"context"
	"database/sql"
	"errors"

	"github.com/lib/pq"

	"smsc.local/centre/internal/config"
	"smsc.local/centre/internal/smsc"
)

func (s *transaction) Routes(a smsc.Address) ([]string, error) {
	var routes pq.StringArray
	err := s.tx.QueryRow("SELECT gateways FROM smsc_route WHERE home=$1 AND subscriber=$2", s.peer.Home, addressJSON(a)).Scan(&routes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return routes, err
}

// Import a site's declared subscribers atomically. Readers see the previous or
// new version; the command leaves subscribers outside the import intact.
func Provision(ctx context.Context, db *sql.DB, cfg config.Config) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("CREATE TEMP TABLE incoming_route (LIKE smsc_route) ON COMMIT DROP"); err != nil {
		return err
	}
	stmt, err := tx.Prepare(pq.CopyIn("incoming_route", "home", "subscriber", "gateways"))
	if err != nil {
		return err
	}
	defer stmt.Close()
	for home, h := range cfg.Homes {
		for _, sub := range h.Subscribers {
			if _, err = stmt.Exec(home, addressJSON(sub.Address), pq.Array(sub.Gateways)); err != nil {
				return err
			}
		}
	}
	if _, err = stmt.Exec(); err != nil {
		return err
	}
	if err = stmt.Close(); err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO smsc_route SELECT * FROM incoming_route ORDER BY home,subscriber
 ON CONFLICT(home,subscriber) DO UPDATE SET gateways=excluded.gateways WHERE smsc_route.gateways<>excluded.gateways`)
	if err != nil {
		return err
	}
	return tx.Commit()
}
