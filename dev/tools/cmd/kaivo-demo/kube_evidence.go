package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	evidenceReconnectBudget = 2 * time.Minute
	evidenceConnectTimeout  = 10 * time.Second
	evidenceQueryTimeout    = 20 * time.Second
	evidenceInitialPause    = 500 * time.Millisecond
	evidenceMaxPause        = 5 * time.Second
)

type evidenceReadFailure struct {
	message string
	cause   error
	closed  bool
}

func (e *evidenceReadFailure) Error() string { return e.message }

func readForwardedEvidence(ctx context.Context, cfg *pgx.ConnConfig, source, query string, args ...any) ([]object, error) {
	connect, cancel := context.WithTimeout(ctx, evidenceConnectTimeout)
	c, err := pgx.ConnectConfig(connect, cfg)
	cancel()
	if err != nil {
		return nil, err
	}
	read, cancel := context.WithTimeout(ctx, evidenceQueryTimeout)
	defer cancel()
	defer c.Close(read)
	return readEvidenceRows(read, c, source, query, args...)
}

var sqlState = regexp.MustCompile("^[A-Z0-9]{5}$")

func certificateFailure(err error) bool {
	var verification *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	var roots x509.SystemRootsError
	var critical x509.UnhandledCriticalExtension
	var constraint x509.ConstraintViolationError
	var algorithm x509.InsecureAlgorithmError
	return errors.As(err, &verification) || errors.As(err, &authority) || errors.As(err, &invalid) ||
		errors.As(err, &hostname) || errors.As(err, &roots) || errors.As(err, &critical) ||
		errors.As(err, &constraint) || errors.As(err, &algorithm)
}

// A server rejection is definitive at either stage. Local query errors also
// keep their original stage diagnostic unless the connection was lost.
func classifyEvidence(owner string, err error) (string, error) {
	read, duringRead := err.(*evidenceReadFailure)
	if duringRead {
		err = read.cause
	} else {
		// pgx joins failures from TLS and other configured fallbacks. A fallback
		// rejection proves nothing after a transient first failure: the server
		// may only refuse plaintext. The next attempt settles it.
		var joined interface{ Unwrap() []error }
		if errors.As(err, &joined) {
			var rejected error
			for _, cause := range joined.Unwrap() {
				class, rejection := classifyEvidence(owner, cause)
				if rejection == nil {
					return class, nil
				}
				rejected = rejection
			}
			return "", rejected
		}
		if certificateFailure(err) {
			return "", fmt.Errorf("%s evidence connection rejected (certificate verification)", owner)
		}
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		class := "server rejection"
		if sqlState.MatchString(pg.Code) {
			class = "SQLSTATE " + pg.Code
			if pg.Code == "57P01" || pg.Code == "57P02" || pg.Code == "57P03" ||
				strings.HasPrefix(pg.Code, "53") || strings.HasPrefix(pg.Code, "08") {
				return class, nil
			}
		}
		if duringRead {
			return "", read
		}
		return "", fmt.Errorf("%s evidence connection rejected (%s)", owner, class)
	}
	if errors.Is(err, pgconn.ErrConnClosed) {
		return "connection closed", nil
	}
	class := transportClass(err)
	var network net.Error
	if duringRead && !read.closed && class == "transport error" && !errors.As(err, &network) {
		return "", read
	}
	return class, nil
}

func (k *kubeEnvironment) queryRows(parent context.Context, owner, source, query string, args ...any) ([]object, error) {
	ctx, cancel := k.recoveryContext(parent, evidenceReconnectBudget)
	defer cancel()
	domain := k.domain(owner)
	service := domain + "-pg-rw"
	var previous *forward
	var attempts, restarts int
	var last string
	delay := evidenceInitialPause
	for recoveryErr(ctx) == nil {
		if attempts > 0 {
			waitRecovery(ctx, delay)
			if recoveryErr(ctx) != nil {
				break
			}
			delay = min(2*delay, evidenceMaxPause)
			k.trace(fmt.Sprintf("%s database connection attempt %d failed (%s), retrying on attempt %d", owner, attempts, last, attempts+1))
		}
		attempts++
		restarted, err := k.ensureForward(ctx, service)
		if restarted {
			restarts++
			previous = nil
		}
		if err != nil {
			last = launchFailure
			continue
		}
		cfg, err := k.databaseConfig(ctx, domain, owner)
		if errors.Is(err, errKubectlGet) {
			last = "secret lookup failed"
			previous = nil
			continue
		}
		if err != nil {
			return nil, err
		}

		// Retrying starts the entire read-only transaction on a fresh connection.
		rows, err := k.readEvidence(ctx, cfg, source, query, args...)
		if err == nil {
			return rows, nil
		}
		if ended := recoveryErr(ctx); ended != nil {
			last = transportClass(ended)
			break
		}
		last, err = classifyEvidence(owner, err)
		if err != nil {
			return nil, err
		}
		f := k.forwards[service]
		if f == nil || f.current.exited() {
			previous = nil
			continue
		}
		if previous != f.current {
			previous = f.current
			continue
		}
		restarts++
		if err := k.restartForward(ctx, service); err != nil {
			last = launchFailure
		}
		previous = nil
	}
	if err := recoveryErr(parent); err != nil {
		return nil, err
	}
	if err := k.ctx.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("%s evidence connection failed: gave up after %s (%d attempts, %d port-forward restarts); last failure: %s",
		owner, evidenceReconnectBudget, attempts, restarts, last)
}
