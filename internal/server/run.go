package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"smsc.local/centre/internal/config"
	"smsc.local/centre/internal/httpapi"
	"smsc.local/centre/internal/postgres"
	"smsc.local/centre/internal/smsc"
)

func Run(ctx context.Context, path string, importRoutes bool) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cfg, err := config.Decode(data)
	if err != nil {
		return err
	}
	ca, err := os.ReadFile(cfg.ClientCA)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return errors.New("invalid client CA")
	}
	pair, err := tls.LoadX509KeyPair(cfg.Certificate, cfg.PrivateKey)
	if err != nil {
		return err
	}
	dsn := os.Getenv("SMSC_DATABASE_URL")
	if dsn == "" {
		return errors.New("set SMSC_DATABASE_URL")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(cfg.DBConnections)
	db.SetMaxIdleConns(cfg.DBConnections / 2)
	startup, cancel := context.WithTimeout(ctx, 15*time.Second)
	err = postgres.Migrate(startup, db)
	cancel()
	if err != nil {
		return fmt.Errorf("database migration: %w", err)
	}
	if importRoutes {
		return postgres.Provision(ctx, db, cfg)
	}
	seconds := func(n int) time.Duration { return time.Duration(n) * time.Second }
	store := postgres.New(db, seconds(cfg.LeaseSeconds), seconds(cfg.RetrySeconds), seconds(cfg.ValiditySeconds))
	service := smsc.New(store, seconds(cfg.ValiditySeconds))
	handler := httpapi.New(service, cfg, db.Stats)
	for _, home := range cfg.Homes {
		home.Subscribers = nil
	}
	stopMetrics, err := handler.Monitor()
	if err != nil {
		return err
	}
	defer stopMetrics()
	server := &http.Server{Addr: cfg.Listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}}
	worker, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-worker.Done():
				return
			case <-tick.C:
				limit, cancel := context.WithTimeout(worker, 8*time.Second)
				err := store.Expire(limit)
				cancel()
				if err != nil && worker.Err() == nil {
					log.Printf("expiry transaction failed (%T)", err)
				}
			}
		}
	}()
	exited := make(chan error, 1)
	go func() { exited <- server.ListenAndServeTLS("", "") }()
	select {
	case <-ctx.Done():
		limit, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = server.Shutdown(limit)
		cancel()
	case err = <-exited:
	}
	stop()
	<-done
	return err
}
