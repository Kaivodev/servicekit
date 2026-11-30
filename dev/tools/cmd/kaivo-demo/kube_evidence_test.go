package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	syncatomic "sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Kaivodev/servicekit/devcert"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

func evidenceDriver(t *testing.T) (*driver, *kubeEnvironment) {
	t.Helper()
	d, k := forwardTestDriver(t)
	cfg, err := pgx.ParseConfig("postgres://payment@127.0.0.1/aipay_payment?sslmode=disable")
	check(err)
	k.databases["payment"] = cfg
	return d, k
}

func TestForwardRecoveryEvidenceReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, k := evidenceDriver(t)
		f := k.forwards["business-pg-rw"]
		close(f.current.done)
		launch := k.launchForward
		var launches, attempts int
		k.launchForward = func(ctx context.Context, ns, service string, ports []string) (*forward, error) {
			launches++
			if launches <= 3 {
				return nil, errors.New("private-sentinel")
			}
			return launch(ctx, ns, service, ports)
		}
		var processes []*forward
		k.readEvidence = func(ctx context.Context, cfg *pgx.ConnConfig, source, query string, args ...any) ([]object, error) {
			attempts++
			processes = append(processes, f.current)
			if cfg.User != "payment" || cfg == k.databases["payment"] || source != "facts" || query != "SELECT $1" || args[0] != 1 {
				t.Fatal("lost cached configuration or query on retry")
			}
			if attempts <= 2 {
				time.Sleep(8 * time.Second)
				return nil, fmt.Errorf("private-sentinel: %w", syscall.ECONNREFUSED)
			}
			return []object{{"row": "complete"}}, nil
		}
		start := time.Now()
		rows, err := d.queryRows(d.ctx, "payment", "facts", "SELECT $1", 1)
		trace := strings.Join(d.active.Requests, "\n")
		if err != nil || len(rows) != 1 || rows[0]["row"] != "complete" || time.Since(start) <= 20*time.Second ||
			attempts != 3 || launches != 5 || processes[0] != processes[1] || processes[1] == processes[2] || !processes[0].exited() ||
			!strings.Contains(trace, "payment database connection attempt 3 failed (port-forward launch failed), retrying on attempt 4") ||
			!strings.Contains(trace, "Replaced unresponsive port-forward for business-pg-rw") || strings.Contains(trace, "sentinel") {
			t.Fatalf("rows %v, error %v, elapsed %v, launches %d, attempts %d, trace %s", rows, err, time.Since(start), launches, attempts, trace)
		}
	})
}

func TestForwardRecoveryEvidenceBudget(t *testing.T) {
	for _, launch := range []bool{false, true} {
		t.Run(fmt.Sprintf("launch=%t", launch), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d, k := evidenceDriver(t)
				if launch {
					close(k.forwards["business-pg-rw"].current.done)
					k.launchForward = func(context.Context, string, string, []string) (*forward, error) {
						return nil, errors.New("private-sentinel")
					}
				}
				k.readEvidence = func(context.Context, *pgx.ConnConfig, string, string, ...any) ([]object, error) {
					if launch {
						t.Fatal("connected without a forward")
					}
					return nil, fmt.Errorf("private-sentinel: %w", io.EOF)
				}
				start := time.Now()
				_, err := d.queryRows(d.ctx, "payment", "facts", "SELECT 1")
				restarts, class := 13, "connection closed"
				if launch {
					restarts, class = 27, "port-forward launch failed"
				}
				want := fmt.Sprintf("payment evidence connection failed: gave up after 2m0s (27 attempts, %d port-forward restarts); last failure: %s", restarts, class)
				if time.Since(start) != 2*time.Minute || err == nil || err.Error() != want ||
					strings.Contains(strings.Join(d.active.Requests, " "), "sentinel") {
					t.Fatalf("elapsed %v, error %v, want %s", time.Since(start), err, want)
				}
			})
		})
	}
}

func TestForwardRecoveryEvidenceCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, k := evidenceDriver(t)
		ctx, cancel := context.WithCancel(d.ctx)
		defer cancel()
		time.AfterFunc(100*time.Millisecond, cancel)
		k.readEvidence = func(context.Context, *pgx.ConnConfig, string, string, ...any) ([]object, error) {
			return nil, io.ErrUnexpectedEOF
		}
		start := time.Now()
		_, err := d.queryRows(ctx, "payment", "facts", "SELECT 1")
		if err != context.Canceled || time.Since(start) != 100*time.Millisecond || len(d.active.Requests) != 0 {
			t.Fatalf("elapsed %v, error %v, trace %v", time.Since(start), err, d.active.Requests)
		}
	})
}

func TestForwardRecoveryEvidenceRejection(t *testing.T) {
	pg := func(code string) error { return &pgconn.PgError{Code: code, Message: "private-sentinel"} }
	for _, tc := range []struct {
		name  string
		cause error
		want  string
	}{
		{"fallback credentials", fmt.Errorf("private-sentinel: %w", errors.Join(pg("28000"), pg("28P01"))), "payment evidence connection rejected (SQLSTATE 28P01)"},
		{"fallback after a transient failure", errors.Join(io.ErrUnexpectedEOF, pg("28000")), ""},
		{"credentials", pg("28P01"), "payment evidence connection rejected (SQLSTATE 28P01)"},
		{"certificate", x509.UnknownAuthorityError{}, "payment evidence connection rejected (certificate verification)"},
		{"begin", &evidenceReadFailure{message: "cannot begin read-only evidence transaction", cause: pg("42501")}, "cannot begin read-only evidence transaction"},
		{"query", &evidenceReadFailure{message: "read-only evidence query failed: facts", cause: pg("42P01")}, "read-only evidence query failed: facts"},
		{"rows", &evidenceReadFailure{message: "evidence read failed: facts", cause: pg("22000")}, "evidence read failed: facts"},
		{"shutdown", pg("57P01"), ""}, {"crash", pg("57P02"), ""}, {"starting", pg("57P03"), ""},
		{"resources", pg("53300"), ""}, {"connection", pg("08006"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d, k := evidenceDriver(t)
				attempts := 0
				k.readEvidence = func(context.Context, *pgx.ConnConfig, string, string, ...any) ([]object, error) {
					attempts++
					if attempts == 1 {
						return nil, tc.cause
					}
					return []object{{"ok": true}}, nil
				}
				_, err := d.queryRows(d.ctx, "payment", "facts", "SELECT 1")
				if tc.want == "" {
					if err != nil || attempts != 2 || strings.Contains(strings.Join(d.active.Requests, " "), "sentinel") {
						t.Fatalf("expected recovery, attempts %d, error %v, trace %v", attempts, err, d.active.Requests)
					}
				} else if err == nil || err.Error() != tc.want || attempts != 1 || len(d.active.Requests) != 0 {
					t.Fatalf("attempts %d, error %v, want %q", attempts, err, tc.want)
				}
			})
		})
	}
}

func TestForwardRecoveryEvidenceSecret(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, k := forwardTestDriver(t)
		name := k.namespaces["business"] + "_pg-payment.json"
		check(atomic(filepath.Join(k.dir, name), []byte(`{"data":{"uri":"private-sentinel"}}`)))
		command := k.command
		k.command = []string{"missing-test-kubectl"}
		k.trace = func(s string) { d.trace(s); k.command = command }
		_, err := d.queryRows(d.ctx, "payment", "facts", "SELECT 1")
		if err == nil || err.Error() != "invalid Secret field pg-payment/uri" || !slices.Equal(d.active.Requests,
			[]string{"payment database connection attempt 1 failed (secret lookup failed), retrying on attempt 2"}) {
			t.Fatalf("error %v, trace %v", err, d.active.Requests)
		}
	})
}

func TestForwardRecoveryNativeEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newDriver(t.TempDir(), "", "test")
		d.active = &result{}
		// A missing Unix socket fails immediately, independently of host TCP ports.
		check(atomic(filepath.Join(d.root, "env/payment-migrate.env"), []byte("AIPAY_DATABASE_URL=host='"+d.root+"' user=payment sslmode=disable\n")))
		start := time.Now()
		_, err := d.queryRows(d.ctx, "payment", "facts", "SELECT 1")
		want := []string{
			"payment database connection attempt 1 failed, retrying on attempt 2",
			"payment database connection attempt 2 failed, retrying on attempt 3",
			"payment database connection attempt 3 failed, retrying on attempt 4",
		}
		if err == nil || err.Error() != "payment evidence connection failed" || !slices.Equal(d.active.Requests, want) || time.Since(start) != 2*time.Second {
			t.Fatalf("elapsed %v, error %v, trace %v", time.Since(start), err, d.active.Requests)
		}
	})
}

// Drive pgx through a real TLS session with a protocol peer. The first read
// receives one row and loses its connection before CommandComplete.
func TestForwardRecoveryEvidencePartialRows(t *testing.T) {
	// Reuse the standard loopback certificate for the in-memory TLS peer.
	cert := httptest.NewTLSServer(nil)
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate())
	serverTLS := cert.TLS.Clone()
	cert.Close()
	synctest.Test(t, func(t *testing.T) {
		d, k := evidenceDriver(t)
		cfg := k.databases["payment"]
		cfg.TLSConfig = &tls.Config{ServerName: "127.0.0.1", RootCAs: roots, MinVersion: tls.VersionTLS12}
		cfg.SSLNegotiation = "direct"
		cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
		var reads syncatomic.Int32
		cfg.DialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				defer server.Close()
				conn := tls.Server(server, serverTLS)
				peer := pgproto3.NewBackend(conn, conn)
				msg, err := peer.ReceiveStartupMessage()
				if err != nil {
					t.Error(err)
					return
				}
				if _, cancel := msg.(*pgproto3.CancelRequest); cancel {
					return
				}
				peer.Send(&pgproto3.AuthenticationOk{})
				peer.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{1, 2, 3, 4}})
				peer.Send(&pgproto3.ParameterStatus{Name: "client_encoding", Value: "UTF8"})
				peer.Send(&pgproto3.ParameterStatus{Name: "standard_conforming_strings", Value: "on"})
				peer.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
				if err := peer.Flush(); err != nil {
					t.Error(err)
					return
				}
				for {
					msg, err := peer.Receive()
					if err != nil {
						t.Error(err)
						return
					}
					if _, done := msg.(*pgproto3.Terminate); done {
						return
					}
					q, ok := msg.(*pgproto3.Query)
					if !ok {
						t.Errorf("unexpected message %T", msg)
						return
					}
					tag, status := "BEGIN", byte('T')
					switch q.String {
					case "begin read only":
					case "rollback":
						tag, status = "ROLLBACK", 'I'
					case "SELECT to_jsonb(facts) FROM (SELECT 1) AS facts":
						attempt := reads.Add(1)
						peer.Send(&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{{Name: []byte("facts"), DataTypeOID: 3802}}})
						peer.Send(&pgproto3.DataRow{Values: [][]byte{fmt.Appendf(nil, `{"attempt":"%d"}`, attempt)}})
						if attempt == 1 {
							if err := peer.Flush(); err != nil {
								t.Error(err)
							}
							return
						}
						tag = "SELECT 1"
					default:
						t.Errorf("unexpected query %q", q.String)
						return
					}
					peer.Send(&pgproto3.CommandComplete{CommandTag: []byte(tag)})
					peer.Send(&pgproto3.ReadyForQuery{TxStatus: status})
					if err := peer.Flush(); err != nil {
						t.Error(err)
						return
					}
				}
			}()
			return client, nil
		}
		rows, err := d.queryRows(d.ctx, "payment", "facts", "SELECT 1")
		if err != nil || reads.Load() != 2 || len(rows) != 1 || rows[0]["attempt"] != "2" {
			t.Fatalf("reads %d, rows %v, error %v", reads.Load(), rows, err)
		}
	})
}

func TestDatabaseConfigUsesCNPGCAAndURIHostname(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	rightCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	other := filepath.Join(t.TempDir(), "certs")
	if err := devcert.Generate(other, "demo.test", []string{"ledger"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, host string
		ca         []byte
		ok         bool
	}{
		{"correct CA and name", "example.com", rightCA, true}, {"wrong CA", "example.com", file(filepath.Join(other, "ca.crt")), false},
		{"wrong name", "mismatch.beta.test", rightCA, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := fakeKube(t)
			k.base = server.Listener.Addr().(*net.TCPAddr).Port - 6
			t.Setenv("DEMO_TEST_VALUE", "postgresql://ledger:secret-sentinel@"+tc.host+"/aipay_ledger?sslmode=verify-full&sslrootcert=/pod/only/ca.crt")
			path := filepath.Join(k.dir, "kaivo-ledger_ledger-pg-ca.json")
			check(atomic(path, encoded(object{"data": object{"ca.crt": base64.StdEncoding.EncodeToString(tc.ca)}})))
			cfg, err := k.databaseConfig(t.Context(), "ledger", "ledger")
			if err != nil || cfg.Host != "127.0.0.1" || len(cfg.Fallbacks) != 0 || cfg.TLSConfig == nil ||
				cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.ServerName != tc.host || cfg.RuntimeParams["default_transaction_read_only"] != "on" {
				t.Fatal("invalid forwarded TLS config", err)
			}
			conn, err := tls.Dial("tcp", net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port)), cfg.TLSConfig)
			if conn != nil {
				conn.Close()
			}
			if (err == nil) != tc.ok || err != nil && !certificateFailure(err) {
				t.Fatal("unexpected certificate verification result", err)
			}
		})
	}
	t.Run("verify-ca without sslrootcert", func(t *testing.T) {
		k := fakeKube(t)
		t.Setenv("DEMO_TEST_VALUE", "postgres://ledger@ledger.test/aipay_ledger?sslmode=verify-ca")
		cfg, err := k.databaseConfig(t.Context(), "ledger", "ledger")
		if err != nil || cfg.TLSConfig == nil || cfg.TLSConfig.VerifyPeerCertificate == nil {
			t.Fatal("expected pgx verify-ca configuration", err)
		}
	})
	for _, query := range []string{"sslmode=verify-ca&sslrootcert=/pod/file", "sslmode=verify-full&sslrootcert=/pod/file"} {
		k := fakeKube(t)
		t.Setenv("DEMO_TEST_VALUE", "postgres://ledger:secret-sentinel@ledger.test/aipay_ledger?"+query)
		_, err := k.databaseConfig(t.Context(), "ledger", "ledger")
		if err == nil || strings.Contains(err.Error(), "sentinel") || strings.Contains(query, "verify-ca") && !strings.Contains(err.Error(), "use verify-full") {
			t.Fatal("verify-ca or missing CA accepted")
		}
	}
}
