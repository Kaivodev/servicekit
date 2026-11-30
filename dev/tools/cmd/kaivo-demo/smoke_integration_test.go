//go:build integration

package main

import (
	"encoding/base64"
	"testing"
)

func TestSmokeReadOnlyEvidence(t *testing.T) {
	d := newDriver(t.TempDir(), "", "smoke")
	db := demoTestDatabase(t, d.root, "ledger", "payment")
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := db.Exec(t.Context(), sql, args...)
		if err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE payment_configuration_versions(scope text,kind text,control_version bigint,effective_at timestamptz,data jsonb);
		CREATE VIEW payment_active_configurations AS SELECT DISTINCT ON(scope) * FROM payment_configuration_versions
		WHERE effective_at<=clock_timestamp() ORDER BY scope,control_version DESC;
		CREATE TABLE ledger_accounts(id bigint PRIMARY KEY,code text UNIQUE);
		CREATE TABLE ledger_balances(account_id bigint PRIMARY KEY,balance_units bigint);
		CREATE TABLE ledger_trade_reservations(order_id uuid,seller_account_id uuid,account_id uuid,
		escrow_usdt bigint,recipient_usdt bigint,platform_fee_usdt bigint,status text,reserve_seq bigint,
		released_seq bigint,paid_verified_at timestamptz,risk_release_at timestamptz)`)
	channel, seller, merchant, order := id(), id(), id(), id()
	d.put("uuid/channel", channel)
	d.put("seller-account", seller)
	d.put("merchant-account", merchant)
	addChannel := func(account, code string, version int, enabled bool, minAmount int, gateway string) {
		t.Helper()
		config := base64.StdEncoding.EncodeToString(encoded(object{"gateway": gateway}))
		exec(`INSERT INTO payment_configuration_versions VALUES ($1,'channel',$2,now(),$3)`, "channel/"+account, version,
			encoded(object{"channel_account_id": account, "channel_code": code, "seller_account_id": seller, "min_amount_fiat": minAmount, "max_amount_fiat": 10000, "payment_methods": []string{"alipay"}, "fiat_currency": "CNY", "enabled": enabled, "config_json": config}))
	}
	gateway := d.addresses().gateway
	addChannel(channel, md5Channel, 1, true, 1, gateway)
	other := id()
	addChannel(other, epayChannel, 1, true, 101, "https://other.example.com")
	d.checkSmokeChannel()
	addChannel(other, epayChannel, 2, true, 100, "https://other.example.com")
	expectFailure(t, d.checkSmokeChannel)
	addChannel(other, epayChannel, 3, false, 1, "https://other.example.com")
	d.checkSmokeChannel()
	addChannel(channel, md5Channel, 2, true, 1, "https://other.example.com")
	expectFailure(t, d.checkSmokeChannel)
	addChannel(channel, md5Channel, 3, false, 1, gateway)
	expectFailure(t, d.checkSmokeChannel)

	exec(`INSERT INTO ledger_accounts VALUES (1,$1),(2,$2),(3,$3),(4,$4),(5,$5),(6,$6)`,
		"user_available:USDT:"+seller, "user_available:USDT:"+merchant, "user_risk_held:USDT:"+merchant,
		feeAccountCodes[0], feeAccountCodes[1], feeAccountCodes[2])
	exec("INSERT INTO ledger_balances VALUES (1,20),(3,1),(4,1),(5,2),(6,3)")
	exec(`INSERT INTO ledger_trade_reservations VALUES ($1,$2,$3,10,9,1,'RESERVED',1,NULL,NULL,NULL)`, order, seller, merchant)
	for _, status := range []string{"RESERVED", "REFUND_PENDING", "DISPUTED", "RELEASED"} {
		exec(`UPDATE ledger_trade_reservations SET status=$1`, status)
		due := int64(1)
		if status == "RELEASED" {
			due = 0
		}
		row := d.smokeBalances()
		if num(row, "seller") != 20 || num(row, "merchant") != 0 || num(row, "ledger_fee_accounts") != 6 || num(row, "held") != 1 || num(row, "open_reservations") != due {
			t.Fatal(row)
		}
		if h := d.smokeReservation(order); h["status"] != status || num(h, "escrow_usdt") != 10 || h["account_id"] != merchant {
			t.Fatal(h)
		}
	}
}
