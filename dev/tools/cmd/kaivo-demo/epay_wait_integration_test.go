//go:build integration

package main

import (
	"testing"
	"time"
)

func TestEPayWaitUsesHistoricalConfiguration(t *testing.T) {
	root := t.TempDir()
	db := demoTestDatabase(t, root, "payment")
	_, err := db.Exec(t.Context(), `CREATE TABLE payment_orders(id text, channel_account_id text, routing_control_version bigint, data jsonb);
		CREATE TABLE payment_configuration_versions(scope text, control_version bigint, kind text, version_id text, plugin_version_id text, data jsonb);
		INSERT INTO payment_orders VALUES ('old','account',1,'{"snapshot":{"plugin_version":"legacy"}}');
		INSERT INTO payment_configuration_versions VALUES
		('channel/account',1,'channel','first','legacy',jsonb_build_object('config_json',encode('{"unpaid_timeout_seconds":"4200"}','base64'))),
		('channel/account',2,'channel','second','current',jsonb_build_object('config_json',encode('{"unpaid_timeout_seconds":"3900"}','base64'))),
		('plugin/legacy',1,'plugin','legacy',null,jsonb_build_object('manifest_json',encode('{"abi_version":3}','base64'))),
		('plugin/current',1,'plugin','current',null,jsonb_build_object('manifest_json',encode('{"abi_version":4}','base64')))`)
	check(err)
	d := newDriver(root, "", "cancel")
	trade := tradeRun{d: d, order: "old"}
	trade.readEPayOrderTiming()
	if trade.timing.abi != 3 {
		t.Fatal("legacy order acquired the newer binding")
	}
	_, err = db.Exec(t.Context(), `ALTER TABLE payment_orders ADD COLUMN upstream_created_at timestamptz, ADD COLUMN upstream_pay_before timestamptz;
		INSERT INTO payment_orders VALUES ('new','account',2,'{"snapshot":{"plugin_version":"current"}}','2030-01-01T12:00:00Z','2030-01-01T12:14:00Z');
		INSERT INTO payment_configuration_versions SELECT scope,3,kind,'third','legacy',data FROM payment_configuration_versions WHERE version_id='first'`)
	check(err)
	trade = tradeRun{d: d, order: "new"}
	trade.readEPayOrderTiming()
	want := time.Date(2030, 1, 1, 13, 19, 0, 0, time.UTC)
	if trade.timing.abi != 4 || !trade.timing.unpaidAt().Equal(want) {
		t.Fatal("lost the v4 order's historical timeout or pay_before")
	}
}
