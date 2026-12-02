package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	_ "github.com/lib/pq"
)

//go:embed schema.sql
var schema string

//go:embed ingress.sql
var ingressSQL string

type config struct {
	ClaimWorkers                                                                                int
	CentreURL, Certificate, PrivateKey, CentreCA, Home, Gateway, Instance, CallDomain, SCNumber string
	Workers                                                                                     int
}

var identifier = regexp.MustCompile("^[A-Za-z0-9._:-]{1,128}$")
var number = regexp.MustCompile("^[1-9][0-9]{0,14}$")
var hostName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9.-]{0,80}$")

type bridge struct {
	cfg  config
	db   *sql.DB
	http *http.Client
	base string
}

func connect(cfg config) (*bridge, error) {
	if cfg.ClaimWorkers == 0 {
		cfg.ClaimWorkers = 1
	}
	if cfg.ClaimWorkers < 1 || cfg.ClaimWorkers > 32 || cfg.Workers < 2 {
		return nil, errors.New("invalid worker limits")
	}
	u, err := url.Parse(cfg.CentreURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("invalid SMSC HTTPS origin")
	}
	if !regexp.MustCompile("^[0-9]{5,6}$").MatchString(cfg.Home) || !identifier.MatchString(cfg.Gateway) || !identifier.MatchString(cfg.Instance) || !hostName.MatchString(cfg.CallDomain) || !number.MatchString(cfg.SCNumber) || cfg.Workers < 1 || cfg.Workers > 64 {
		return nil, errors.New("invalid gateway configuration")
	}
	pair, err := tls.LoadX509KeyPair(cfg.Certificate, cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(cfg.CentreCA)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid centre CA")
	}
	dsn := os.Getenv("GW_DATABASE_URL")
	if dsn == "" {
		return nil, errors.New("GW_DATABASE_URL required")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(cfg.Workers + cfg.ClaimWorkers + 2)
	db.SetMaxIdleConns(cfg.Workers + cfg.ClaimWorkers)
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{pair}}, MaxIdleConnsPerHost: cfg.Workers + 2, IdleConnTimeout: time.Minute}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &bridge{cfg, db, client, strings.TrimSuffix(cfg.CentreURL, "/") + "/v1/" + cfg.Home + "/"}, nil
}
func (b *bridge) migrate(ctx context.Context) error {
	tx, err := b.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("SELECT pg_advisory_xact_lock(19258003)"); err != nil {
		return err
	}
	if _, err = tx.Exec("CREATE TABLE IF NOT EXISTS gw_schema(version int PRIMARY KEY,home text NOT NULL,gateway text NOT NULL,domain text NOT NULL)"); err != nil {
		return err
	}
	var v int
	var h, g, d string
	err = tx.QueryRow("SELECT version,home,gateway,domain FROM gw_schema").Scan(&v, &h, &g, &d)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err = tx.Exec(schema); err != nil {
			return err
		}
		_, err = tx.Exec("INSERT INTO gw_schema VALUES(1,$1,$2,$3)", b.cfg.Home, b.cfg.Gateway, b.cfg.CallDomain)
		v = 1
	} else if err == nil && (h != b.cfg.Home || g != b.cfg.Gateway || d != b.cfg.CallDomain) {
		return errors.New("gateway database identity differs")
	}
	if err != nil {
		return err
	}
	switch v {
	case 1:
		// Pre-v2 rows retain NULL CSeq; cutover must account for these separately.
		if _, err = tx.Exec("ALTER TABLE gw_input ADD COLUMN cseq bigint; CREATE TABLE gw_admission(singleton boolean PRIMARY KEY CHECK(singleton),accept_mo boolean NOT NULL); INSERT INTO gw_admission VALUES(true,true)"); err != nil {
			return err
		}
		if _, err = tx.Exec(ingressSQL); err != nil {
			return err
		}
		if _, err = tx.Exec("UPDATE gw_schema SET version=2"); err != nil {
			return err
		}
	case 2:
	default:
		return errors.New("unsupported gateway database schema")
	}
	return tx.Commit()
}
func (b *bridge) post(ctx context.Context, path string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", b.base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if len(data) > 65536 {
		return 0, nil, errors.New("oversized response")
	}
	return resp.StatusCode, data, err
}
func loop(ctx context.Context, wg *sync.WaitGroup, label string, empty time.Duration, op func(context.Context) (bool, error)) {
	defer wg.Done()
	backoff := 100 * time.Millisecond
	for ctx.Err() == nil {
		worked, err := op(ctx)
		delay := empty
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("%s deferred (%T)", label, err)
			delay = backoff
			backoff = min(5*time.Second, 2*backoff)
		} else {
			backoff = 100 * time.Millisecond
			if worked {
				continue
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
func run(ctx context.Context, path string, initOnly bool) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var cfg config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&cfg); err != nil {
		return err
	}
	b, err := connect(cfg)
	if err != nil {
		return err
	}
	defer b.db.Close()
	defer b.http.CloseIdleConnections()
	startup, cancel := context.WithTimeout(ctx, 15*time.Second)
	err = b.migrate(startup)
	cancel()
	if err != nil || initOnly {
		return err
	}
	var wg sync.WaitGroup
	for i := 0; i < cfg.Workers; i++ {
		wg.Add(1)
		results := i < max(1, cfg.Workers/3)
		go loop(ctx, &wg, "outbox", 100*time.Millisecond, func(ctx context.Context) (bool, error) { return b.drain(ctx, results) })
	}
	for lane := 0; lane < b.cfg.ClaimWorkers; lane++ {
		slot := fmt.Sprintf("%s.%d", cfg.Instance, lane)
		wg.Add(1)
		go loop(ctx, &wg, "claim", time.Second, func(ctx context.Context) (bool, error) { return b.claim(ctx, slot) })
	}
	wg.Wait()
	return nil
}
func main() {
	path := flag.String("config", "gateway.json", "gateway configuration")
	initOnly := flag.Bool("init-db", false, "initialize private gateway schema and exit")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *path, *initOnly); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
