package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	_ "github.com/lib/pq"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"smsc.local/centre/internal/config"
	"smsc.local/centre/internal/smsc"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type object = map[string]any

func asJSON(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(data)
}

type harness struct {
	t                *testing.T
	dir, dsn, binary string
	clients          map[string]*http.Client
	configs          [2]config.Config
	files            [2]string
	process          [2]*exec.Cmd
	db               *sql.DB
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}
func certificates(t *testing.T, dir string) map[string]*http.Client {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey := newKey()
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SMSC test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	save := func(name, kind string, der []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	save("ca.pem", "CERTIFICATE", der)
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	clients := map[string]*http.Client{}
	for i, name := range []string{"server", "ims", "nas", "outsider"} {
		key := newKey()
		c := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature}
		if name == "server" {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			c.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			uri, _ := url.Parse("urn:smsc:gateway:" + name)
			c.URIs = []*url.URL{uri}
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err = x509.CreateCertificate(rand.Reader, c, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		priv, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		save(name+".pem", "CERTIFICATE", der)
		save(name+".key", "EC PRIVATE KEY", priv)
		pair, err := tls.LoadX509KeyPair(filepath.Join(dir, name+".pem"), filepath.Join(dir, name+".key"))
		if err != nil {
			t.Fatal(err)
		}
		clients[name] = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}}, MaxIdleConnsPerHost: 32}}
	}
	return clients
}
func (h *harness) command(i int, extra ...string) *exec.Cmd {
	cmd := exec.Command(h.binary, append([]string{"-config", h.files[i]}, extra...)...)
	cmd.Env = append(os.Environ(), "SMSC_DATABASE_URL="+h.dsn)
	cmd.Stderr = os.Stderr
	return cmd
}
func (h *harness) start(i int) {
	h.t.Helper()
	h.process[i] = h.command(i)
	if err := h.process[i].Start(); err != nil {
		h.t.Fatal(err)
	}
	end := time.Now().Add(8 * time.Second)
	for time.Now().Before(end) {
		_, err := h.request(i, "ims", "lookup", object{"messageId": "probe"}, 404)
		if err == nil {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	h.t.Fatal("startup timeout")
}
func (h *harness) kill(i int) {
	if cmd := h.process[i]; cmd != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		h.process[i] = nil
	}
}
func (h *harness) request(i int, gw, op string, data object, status int) (object, error) {
	resp, err := h.clients[gw].Post("https://"+h.configs[i].Listen+"/v1/46088/"+op, "application/json", strings.NewReader(asJSON(data)))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != status {
		return nil, fmt.Errorf("%s: expected %d, got %d: %s", op, status, resp.StatusCode, b)
	}
	var out object
	if len(b) > 0 {
		err = json.Unmarshal(b, &out)
	}
	return out, err
}
func (h *harness) post(i int, gw, op string, d object, want int) object {
	h.t.Helper()
	out, err := h.request(i, gw, op, d, want)
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}
func TestPostgresRecoveryAndScale(t *testing.T) {
	base := os.Getenv("SMSC_TEST_DSN")
	binary := os.Getenv("SMSC_TEST_BINARY")
	if base == "" || binary == "" {
		t.Skip("set SMSC_TEST_DSN (libpq keyword DSN) and SMSC_TEST_BINARY")
	}
	admin, err := sql.Open("postgres", base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := fmt.Sprintf("smsc_it_%d", time.Now().UnixNano())
	if _, err = admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if !t.Failed() {
			if _, err := admin.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
				t.Error(err)
			}
		} else {
			t.Log("preserved failure schema", schema)
		}
	}()
	h := &harness{t: t, dir: t.TempDir(), dsn: base + " search_path=" + schema, binary: binary}
	h.clients = certificates(t, h.dir)
	defer func() {
		for _, cl := range h.clients {
			cl.CloseIdleConnections()
		}
	}()
	h.db, err = sql.Open("postgres", h.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer h.db.Close()
	alice, bob, sc := smsc.Address{Digits: "12025550101", TON: 1, NPI: 1}, smsc.Address{Digits: "12025550102", TON: 1, NPI: 1}, smsc.Address{Digits: "12025550100", TON: 1, NPI: 1}
	for i := range h.configs {
		c := config.Config{Listen: freePort(t), Certificate: filepath.Join(h.dir, "server.pem"), PrivateKey: filepath.Join(h.dir, "server.key"), ClientCA: filepath.Join(h.dir, "ca.pem"), LeaseSeconds: 2, RetrySeconds: 1, ValiditySeconds: 3600,
			Homes: map[string]*config.Home{"46088": {SCAddress: sc, Gateways: map[string]string{"ims": "ims", "nas": "nas"}, Subscribers: []config.Subscriber{{Address: alice, Gateways: []string{"ims"}}, {Address: bob, Gateways: []string{"nas", "ims"}}}}}}
		c.MetricsListen = freePort(t)
		h.configs[i] = c
		h.files[i] = filepath.Join(h.dir, fmt.Sprintf("site%d.json", i))
		if err = os.WriteFile(h.files[i], []byte(asJSON(c)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = h.command(0, "-provision-routes").Run(); err != nil {
		t.Fatal(err)
	}
	defer h.kill(0)
	defer h.kill(1)
	h.start(0)
	h.start(1)
	submit := func(key, tp string) object {
		return object{"submissionKey": key, "sender": alice, "scAddress": sc, "submitTpdu": tp}
	}
	req := submit("lost-response", "21230b912120550501f200000141")
	h.post(0, "outsider", "submissions", req, 403)
	// Leave the TCP response unread, wait for an independent SQL connection to see COMMIT, then kill the accepting process.
	tc := h.clients["ims"].Transport.(*http.Transport).TLSClientConfig.Clone()
	tc.ServerName = "127.0.0.1"
	conn, err := tls.Dial("tcp", h.configs[0].Listen, tc)
	if err != nil {
		t.Fatal(err)
	}
	body := asJSON(req)
	_, err = fmt.Fprintf(conn, "POST /v1/46088/submissions HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var id string
	end := time.Now().Add(3 * time.Second)
	for time.Now().Before(end) {
		if err = h.db.QueryRow("SELECT id FROM smsc_message WHERE submission_key='lost-response'").Scan(&id); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if id == "" {
		t.Fatal("submission did not commit", err)
	}
	h.kill(0)
	conn.Close()
	replay := h.post(1, "ims", "submissions", req, 200)
	if replay["messageId"] != id {
		t.Fatal("changed ID on replay")
	}
	h.post(1, "ims", "submissions", submit("lost-response", "01230b912120550501f200000141"), 409)
	h.post(1, "ims", "claims", object{"claimId": "empty"}, 204)
	claim := h.post(1, "nas", "claims", object{"claimId": "lease"}, 200)
	if claim["messageId"] != id {
		t.Fatal(claim)
	}
	h.kill(1)
	h.start(0)
	if asJSON(claim) != asJSON(h.post(0, "nas", "claims", object{"claimId": "lease"}, 200)) {
		t.Fatal("lost persisted lease")
	}
	event := func(a object, key, stage string) object {
		return object{"messageId": a["messageId"], "attemptId": a["attemptId"], "eventId": key, "version": a["version"], "domain": "nas", "transactionId": "rp.51", "stage": stage, "occurredAt": time.Now().UTC()}
	}
	time.Sleep(2100 * time.Millisecond)
	reconcile := h.post(0, "nas", "claims", object{"claimId": "reconcile"}, 200)
	if reconcile["action"] != "reconcile" || reconcile["attemptId"] != claim["attemptId"] || reconcile["version"] != float64(2) {
		t.Fatal(reconcile)
	}
	if h.post(0, "nas", "results", event(claim, "old", "rp_ack"), 200)["disposition"] != "recorded" {
		t.Fatal("old lease not fenced")
	}
	ack := event(reconcile, "current", "rp_ack")
	h.post(0, "nas", "results", ack, 200)
	if h.post(0, "nas", "results", ack, 200)["disposition"] != "duplicate" {
		t.Fatal("duplicate event")
	}
	row := h.post(0, "ims", "lookup", object{"submissionKey": "lost-response", "sender": alice}, 200)
	if row["messageId"] != id || row["state"] != "delivered" || row["reportId"] == nil || bytes.Contains([]byte(asJSON(row)), []byte(alice.Digits)) {
		t.Fatal("bad accounting view", row)
	}
	h.post(0, "ims", "claims", object{"claimId": "empty"}, 204)
	report := h.post(0, "ims", "claims", object{"claimId": "get-report"}, 200)
	if report["messageId"] != row["reportId"] || !strings.HasPrefix(report["mtTpdu"].(string), "0623") {
		t.Fatal("bad status report")
	}
	ra := event(report, "sr-ack", "rp_ack")
	ra["domain"] = "ims"
	h.post(0, "ims", "results", ra, 200)
	h.start(1)
	t.Log("PASS lost acceptance response, hard restart of both processes, fenced reconciliation, report delivery and replay")
	exerciseConcurrency(t, h, submit)
	exerciseRouting(t, h, submit, bob)
	exerciseAdmission(t, h, submit)
}
func exerciseConcurrency(t *testing.T, h *harness, submit func(string, string) object) {
	const workers = 12
	const messages = 1000
	const tp = "01230b912120550501f200000141"
	run := func(n int, work func(int) error) {
		var wg sync.WaitGroup
		fail := make(chan error, workers)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for j := w; j < n; j += workers {
					if err := work(j); err != nil {
						fail <- err
						return
					}
				}
			}(w)
		}
		wg.Wait()
		close(fail)
		for err := range fail {
			t.Fatal(err)
		}
	}
	// Cross-replica duplicate submissions must all resolve to one message.
	run(24, func(i int) error {
		_, err := h.request(i%2, "ims", "submissions", submit("shared", tp), 200)
		return err
	})
	for instances := 1; instances <= 2; instances++ {
		durations := make([]time.Duration, messages)
		start := time.Now()
		run(messages, func(i int) error {
			ts := time.Now()
			_, err := h.request(i%instances, "ims", "submissions", submit(fmt.Sprintf("load-%d-%d", instances, i), tp), 200)
			durations[i] = time.Since(ts)
			return err
		})
		elapsed := time.Since(start)
		sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
		t.Logf("%d active API instance(s), %d clients, %d distinct submissions, %.1f msg/s, p50=%v p95=%v p99=%v", instances, workers, messages, float64(messages)/elapsed.Seconds(), durations[messages/2], durations[(messages*95-1)/100], durations[(messages*99-1)/100])
	}
	drainStart := time.Now()
	run(2*messages+1, func(i int) error {
		a, err := h.request(i%2, "nas", "claims", object{"claimId": fmt.Sprintf("load-poll-%d", i)}, 200)
		if err != nil {
			return err
		}
		_, err = h.request(1-i%2, "nas", "results", object{"messageId": a["messageId"], "attemptId": a["attemptId"], "version": a["version"], "eventId": fmt.Sprintf("load-event-%d", i), "domain": "nas", "transactionId": fmt.Sprintf("txn-%d", i), "occurredAt": time.Now().UTC(), "stage": "rp_ack"}, 200)
		return err
	})
	var unique, delivered, attempts, ready int
	err := h.db.QueryRow(`SELECT count(*),count(*) FILTER(WHERE state='delivered'),
 (SELECT count(*) FROM smsc_attempt),(SELECT count(*) FROM smsc_ready) FROM smsc_message`).Scan(&unique, &delivered, &attempts, &ready)
	if err != nil || unique != 2*messages+3 || delivered != unique || attempts != unique || ready != 0 {
		t.Fatalf("ledger messages=%d delivered=%d attempts=%d ready=%d err=%v", unique, delivered, attempts, ready, err)
	}
	t.Logf("PASS ledger messages=%d delivered=%d distinct attempts=%d ready=%d", unique, delivered, attempts, ready)
	t.Logf("claim + RP-ACK drain rate %.1f messages/s", float64(2*messages+1)/time.Since(drainStart).Seconds())
	start := time.Now()
	run(120, func(i int) error {
		_, err := h.request(i%2, "nas", "claims", object{"claimId": fmt.Sprintf("idle-%d", i)}, 204)
		return err
	})
	t.Logf("120 empty v1 polls, elapsed %v (each distinct key durably records its 204)", time.Since(start))
}
