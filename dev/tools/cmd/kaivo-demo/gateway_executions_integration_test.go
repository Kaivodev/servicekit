//go:build integration

package main

import (
	"slices"
	"testing"
)

func TestGatewayExecutionCounts(t *testing.T) {
	root := t.TempDir()
	db := demoTestDatabase(t, root, "payment")
	_, err := db.Exec(t.Context(), `CREATE TABLE payment_gateway_executions(operation text,category text,error_code text);
 INSERT INTO payment_gateway_executions VALUES ('create','failed','timeout'), ('create','failed','timeout'),
 ('create','failed','invalid'), ('create','succeeded',NULL), ('query','failed','timeout')`)
	check(err)
	d := newDriver(root, "", gatewayExecutions)
	d.run(gatewayExecutions)
	rows := d.active.Evidence["gateway executions"].([]object)
	var counts []string
	for _, r := range rows {
		if len(r) != 4 {
			t.Fatal("unexpected execution evidence fields")
		}
		code, _ := r["error_code"].(string)
		counts = append(counts, str(r, "operation")+"/"+str(r, "category")+"/"+code+" "+str(r, "n"))
	}
	if !slices.Equal(counts, []string{"create/failed/invalid 1", "create/failed/timeout 2", "create/succeeded/ 1", "query/failed/timeout 1"}) {
		t.Fatal(counts)
	}
}
