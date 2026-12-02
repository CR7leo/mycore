package postgres

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"time"

	"smsc.local/centre/internal/smsc"
)

//go:embed schema.sql
var schema string

func Migrate(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("SELECT pg_advisory_xact_lock(19258001)"); err != nil {
		return err
	}
	if _, err = tx.Exec("CREATE TABLE IF NOT EXISTS smsc_schema(version integer PRIMARY KEY)"); err != nil {
		return err
	}
	var version int
	if err = tx.QueryRow("SELECT COALESCE(max(version),0) FROM smsc_schema").Scan(&version); err != nil {
		return err
	}
	switch version {
	case 0:
		if _, err = tx.Exec(schema); err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO smsc_schema VALUES (1)"); err != nil {
			return err
		}
	case 1:
	default:
		return fmt.Errorf("unsupported SMSC schema version %d", version)
	}
	return tx.Commit()
}

type Store struct {
	db                     *sql.DB
	lease, retry, validity time.Duration
}

func New(db *sql.DB, lease, retry, validity time.Duration) *Store {
	return &Store{db, lease, retry, validity}
}

type transaction struct {
	*Store
	tx   *sql.Tx
	peer smsc.Peer
	now  time.Time
}

func (s *transaction) Now() time.Time { return s.now }
func (s *Store) Within(ctx context.Context, peer smsc.Peer, work func(smsc.Repository) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	call := transaction{Store: s, tx: tx, peer: peer}
	if err = tx.QueryRow("SELECT clock_timestamp()").Scan(&call.now); err != nil {
		return err
	}
	call.now = call.now.UTC()
	if err = work(&call); err != nil {
		return err
	}
	return tx.Commit()
}

func addressJSON(a smsc.Address) string { b, _ := json.Marshal(a); return string(b) }
