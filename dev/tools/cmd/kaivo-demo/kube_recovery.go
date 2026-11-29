package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const (
	backendConfirmBudget = 90 * time.Second
	backendProbeTimeout  = 5 * time.Second
	backendRetryPause    = 2 * time.Second
	launchFailure        = "port-forward launch failed"
)

// A caller can shorten its own wait without shortening kubectl's lifetime.
func (k *kubeEnvironment) recoveryContext(parent context.Context, budget time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(parent, budget)
	stop := context.AfterFunc(k.ctx, cancel)
	if k.ctx.Err() != nil {
		cancel()
	}
	return ctx, func() { stop(); cancel() }
}

// A retry timer and the context timer can wake at the same instant.
func recoveryErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if end, ok := ctx.Deadline(); ok && !time.Now().Before(end) {
		return context.DeadlineExceeded
	}
	return nil
}

func waitRecovery(ctx context.Context, delay time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(delay):
	}
}

func transportClass(err error) string {
	var timed net.Error
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, syscall.EINTR):
		return "interrupted"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timed) && timed.Timeout():
		return "timeout"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed),
		errors.Is(err, io.ErrClosedPipe), strings.Contains(err.Error(), "server closed idle connection"):
		return "connection closed"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return "connection reset"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	default:
		return "transport error"
	}
}

func (k *kubeEnvironment) probeBackend(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, backendProbeTimeout)
	defer cancel()
	address := k.local(0)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/health/live", nil)
	if err != nil {
		return err
	}
	localHTTP.CloseIdleConnections()
	k.recordHTTPUse("backend", address)
	res, err := localHTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	// Even an unhealthy HTTP response confirms the tunnel. Drain it so that the
	// next request reuses this connection: closing it with unread data resets
	// the stream, and kubectl can drop the whole forward over that.
	_, err = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	return err
}

func (k *kubeEnvironment) confirmBackend(parent context.Context) error {
	ctx, cancel := k.recoveryContext(parent, backendConfirmBudget)
	defer cancel()
	var probes, restarts int
	var last string
	for recoveryErr(ctx) == nil {
		restarted, err := k.ensureForward(ctx, "backend")
		if restarted {
			restarts++
		}
		if err != nil {
			last = launchFailure
		} else {
			probes++
			err = k.probeBackend(ctx)
			if err == nil {
				return nil
			}
			last = transportClass(err)
			if recoveryErr(ctx) == nil {
				restarts++
				if err := k.restartForward(ctx, "backend"); err != nil {
					last = launchFailure
				}
			}
		}
		waitRecovery(ctx, backendRetryPause)
	}
	if err := recoveryErr(parent); err != nil {
		return err
	}
	if err := recoveryErr(k.ctx); err != nil {
		return err
	}
	return fmt.Errorf("backend port-forward gave up after %s (%d probes, %d restarts); last failure: %s", backendConfirmBudget, probes, restarts, last)
}

const (
	createTransportAttempts = 3
	createPendingBudget     = time.Minute
	createPendingPause      = 2 * time.Second
)

// Payment serializes creates on (application_id, out_trade_no), which is unique.
// An identical business digest returns the original order. Only signEPay updates
// the form between sends, and the timestamp and signature are outside that digest.
func (k *kubeEnvironment) createEPay(b *browser, version, path string, formValues url.Values, awaitPending bool) (int, object) {
	d := b.d
	number := formValues.Get("out_trade_no")
	poolHost := d.pool.api
	var unknown int
	var pendingUntil time.Time
	for attempt := 1; ; attempt++ {
		if err := k.confirmBackend(d.ctx); err != nil {
			if unknown == 0 {
				stop("POST %s request was not sent: %s", path, err)
			}
			stop("POST %s earlier result unknown for merchant order %s; recovery failed: %s", path, number, err)
		}
		d.signEPay(version, formValues)
		req := b.request(http.MethodPost, path, "application/x-www-form-urlencoded", form(formValues), nil)
		res, err := b.doEPay(req, poolHost)
		var body []byte
		if err == nil {
			body, err = b.readResponse(req, path, res)
			checkEPayPool(poolHost, res.StatusCode, res.Header)
		}
		if err != nil {
			unknown++
			class := transportClass(err)
			if unknown == createTransportAttempts || d.ctx.Err() != nil {
				stop("POST %s transport failed after %d attempts (%s); result unknown, a rerun resends the same merchant order %s", path, attempt, class, number)
			}
			d.trace(fmt.Sprintf("POST %s transport failed (%s); result unknown, resending merchant order %s", path, class, number))
			continue
		}
		code := res.StatusCode
		reply := d.epayReply(version, path, code, body)
		if !awaitPending || unknown == 0 || code != http.StatusOK || reply["code"] != json.Number("-1") || reply["msg"] != epayPendingMessage {
			return code, reply
		}
		k.recordHTTPUse("backend", b.addr) // The completed reply is also backend activity during the polling pause.
		if pendingUntil.IsZero() {
			pendingUntil = time.Now().Add(createPendingBudget)
		}
		d.pause(min(createPendingPause, time.Until(pendingUntil)))
		if !time.Now().Before(pendingUntil) {
			return code, reply
		}
	}
}
