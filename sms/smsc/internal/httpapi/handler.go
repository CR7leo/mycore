package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"smsc.local/centre/internal/config"
	"smsc.local/centre/internal/smsc"
)

type Handler struct {
	config          config.Config
	routes          map[string]route
	requests, polls chan struct{}
	stats           map[string]*counters
	dbStats         func() sql.DBStats
}

func New(service *smsc.Service, cfg config.Config, dbStats func() sql.DBStats) *Handler {
	h := &Handler{config: cfg, routes: routes(service), requests: make(chan struct{}, cfg.DBConnections-1), polls: make(chan struct{}, cfg.DBConnections/2), stats: make(map[string]*counters), dbStats: dbStats}
	for op := range h.routes {
		h.stats[op] = new(counters)
	}
	return h
}

func replyError(w http.ResponseWriter, err error) {
	code, status := "temporarily_unavailable", 503
	var fault smsc.Fault
	if errors.As(err, &fault) {
		code = fault.Error()
		switch fault {
		case smsc.Invalid:
			status = 400
		case smsc.Forbidden:
			status = 403
		case smsc.NotFound:
			status = 404
		case smsc.KeyConflict, smsc.TransactionConflict, smsc.StaleLease:
			status = 409
		case smsc.InvalidTPDU, smsc.InvalidSC, smsc.Unsupported:
			status = 422
		}
	} else if err != nil {
		log.Printf("SMSC transaction failed (%T)", err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code})
}

func (c *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	p := strings.Split(r.URL.Path, "/")
	if len(p) != 4 || p[1] != "v1" {
		replyError(w, smsc.NotFound)
		return
	}
	home, op := p[2], p[3]
	handle, ok := c.routes[op]
	if !ok {
		replyError(w, smsc.NotFound)
		return
	}
	writer := &observed{ResponseWriter: w, status: 200}
	started := time.Now()
	defer func() { c.stats[op].observe(time.Since(started), writer.status) }()
	w = writer
	site := c.config.Homes[home]
	if site == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		replyError(w, smsc.Forbidden)
		return
	}
	var gateway string
	for _, uri := range r.TLS.VerifiedChains[0][0].URIs {
		id, ok := strings.CutPrefix(uri.String(), "urn:smsc:gateway:")
		if ok {
			if gateway != "" || site.Gateways[id] == "" {
				replyError(w, smsc.Forbidden)
				return
			}
			gateway = id
		}
	}
	if gateway == "" {
		replyError(w, smsc.Forbidden)
		return
	}
	// A poll storm must leave capacity for RP results and new submissions.
	if op == "claims" {
		select {
		case c.polls <- struct{}{}:
			defer func() { <-c.polls }()
		default:
			c.stats[op].busy.Add(1)
			busy(w)
			return
		}
	}
	select {
	case c.requests <- struct{}{}:
		defer func() { <-c.requests }()
	default:
		c.stats[op].busy.Add(1)
		busy(w)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		replyError(w, smsc.Invalid)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
	if err != nil || !utf8.Valid(body) {
		replyError(w, smsc.Invalid)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	out, err := handle(ctx, smsc.Peer{Home: home, Gateway: gateway, Domain: site.Gateways[gateway], SCAddress: site.SCAddress}, body)
	if err != nil {
		replyError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if out == nil {
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(204)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func busy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	replyError(w, nil)
}
