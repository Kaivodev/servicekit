package main

import (
	"slices"
	"time"
)

// Create can dispatch to the upstream before it returns. Reject overlapping
// enabled accounts even if their current priority or online state differs.
func (d *driver) checkSmokeChannel() {
	rows := d.rows("payment", "smoke eligible channel accounts", `SELECT data->>'channel_account_id' AS channel_account_id,
		data->>'channel_code' AS channel_code, data->>'seller_account_id' AS seller_account_id,
		convert_from(decode(data->>'config_json','base64'),'UTF8')::jsonb->>'gateway' AS gateway
		FROM payment_active_configurations WHERE kind='channel' AND (data->>'enabled')::boolean
		AND data->>'fiat_currency'='CNY' AND data->'payment_methods' ? 'alipay'
		AND 100 BETWEEN (data->>'min_amount_fiat')::bigint AND (data->>'max_amount_fiat')::bigint`)
	require(len(rows) == 1, "smoke requires exactly one enabled channel account for 1.00 CNY alipay")
	row := rows[0]
	require(row["channel_code"] == md5Channel && row["channel_account_id"] == d.required("uuid/channel") &&
		row["seller_account_id"] == d.required("seller-account") && row["gateway"] == d.addresses().gateway, "eligible channel must be the configured seller's enabled MD5 simulator account and gateway")
	d.evidence("simulator_channel", row)
}

func (d *driver) smokeReservation(order string) object {
	rows := d.rows("ledger", "smoke reservation", `SELECT order_id,seller_account_id,account_id,
		escrow_usdt,recipient_usdt,platform_fee_usdt,status,reserve_seq,released_seq,paid_verified_at,risk_release_at
		FROM ledger_trade_reservations WHERE order_id=$1`, order)
	if len(rows) == 0 {
		return nil
	}
	return oneFact(rows, "smoke ledger reservation")
}

// New ledger accounts are materialized on their first posting. Read all balances
// and open reservations in a single snapshot, including zero for unused codes.
func (d *driver) smokeBalances() object {
	seller, merchant := d.required("seller-account"), d.required("merchant-account")
	codes := slices.Clone(feeAccountCodes)
	var holds []string
	for _, account := range []string{seller, merchant} {
		codes = append(codes, "user_available:USDT:"+account)
		for _, kind := range []string{"trade_escrow", "user_risk_held", "refund_reserved"} {
			holds = append(holds, kind+":USDT:"+account)
		}
	}
	row := oneFact(d.rows("ledger", "smoke ledger balances", `SELECT
		(SELECT jsonb_object_agg(c.code,COALESCE(b.balance_units,0)) FROM unnest($3::text[]) c(code)
		 LEFT JOIN ledger_accounts a USING(code) LEFT JOIN ledger_balances b ON b.account_id=a.id) AS accounts,
		count(*) AS open_reservations,max(risk_release_at) AS risk_release_at FROM ledger_trade_reservations
		WHERE (seller_account_id IN ($1,$2) OR account_id IN ($1,$2)) AND status IN ('RESERVED','REFUND_PENDING','DISPUTED')`,
		seller, merchant, append(codes, holds...)), "smoke ledger snapshot")
	accounts := obj(row["accounts"])
	row["seller"], row["merchant"] = accounts["user_available:USDT:"+seller], accounts["user_available:USDT:"+merchant]
	var fees, held int64
	for _, code := range feeAccountCodes {
		fees += num(accounts, code)
	}
	for _, code := range holds {
		held += num(accounts, code)
	}
	row["ledger_fee_accounts"], row["held"] = fees, held
	return normalized(row)
}

func (d *driver) smokeBaseline() object {
	snap := d.smokeBalances()
	idle := func() bool { return num(snap, "open_reservations") == 0 && num(snap, "held") == 0 }
	if !idle() {
		limit := d.releaseWaitLimit(snap, time.Now(), 2*time.Minute)
		d.waitFor("zero ledger holds and open reservations; "+smokeIdle, limit, func() bool {
			snap = d.smokeBalances()
			return idle()
		})
	}
	return snap
}
