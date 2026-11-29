package main

import (
	"context"
	"io"
	"os/exec"
	"time"
)

func (k *kubeEnvironment) applyMarket() {
	require(k.seed != "", "set KAIVO_STAGING_SEED to the staging seed executable")
	ctx, cancel := context.WithTimeout(k.ctx, 90*time.Second)
	defer cancel()
	producer := exec.CommandContext(ctx, k.seed, "market")
	consumer := k.bin(ctx, "apply", "--server-side", "--field-manager=kaivo-staging-market", "--force-conflicts", "-f", "-")
	pipe, e := producer.StdoutPipe()
	check(e)
	consumer.Stdin = pipe
	producer.Stderr = io.Discard
	consumer.Stderr = io.Discard
	require(producer.Start() == nil, "could not start market seed")
	err := consumer.Run()
	pipe.Close()
	if err != nil {
		cancel()
	}
	seedErr := producer.Wait()
	require(err == nil && seedErr == nil, "market seed or server-side apply failed")
}
func (k *kubeEnvironment) refreshMarket() {
	for _, service := range []string{"payment", "ledger", "reconciliation"} {
		k.requireDevelopment(service)
	}
	k.applyMarket()
	k.waitProjection()
}

type rateWait struct {
	description string
	limit       time.Duration
	query       string
	args        []any
}

func (k *kubeEnvironment) ledgerRateWait() rateWait {
	if k.env("ledger")["AIPAY_LEDGER_DEV_USD_RATES_FILE"] == "" {
		return rateWait{
			description: "the ledger market collector to register a fresh USDT/USD rate",
			limit:       15 * time.Minute,
			query: `SELECT version FROM ledger_usd_rates WHERE asset='USDT' AND NOT carried_over
				AND observed_at BETWEEN now() - interval '15 minutes' AND now() LIMIT 1`,
		}
	}
	var quote struct{ Minute time.Time }
	decode(k.field(k.namespaces["business"], "configmap", "payment-inputs", "rate.json"), &quote)
	require(!quote.Minute.IsZero(), "missing refreshed market minute")
	return rateWait{
		description: "ledger to import the refreshed USDT/USD observation",
		limit:       time.Minute,
		query:       "SELECT version FROM ledger_usd_rates WHERE asset='USDT' AND observed_at=$1 LIMIT 1",
		args:        []any{quote.Minute},
	}
}

func (k *kubeEnvironment) waitProjection() {
	k.pause(k.syncDelay)
}
