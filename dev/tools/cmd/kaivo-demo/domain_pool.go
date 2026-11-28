package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	domainPoolScenario = "domain-pool"
	poolAPI            = "api.aipay.test"
	poolAPI2           = "api2.aipay.test"
	poolPay            = "pay.aipay.test"
	poolPay2           = "pay2.aipay.test"
)

func init() { scenarios[domainPoolScenario] = (*driver).runDomainPool }

func (d *driver) poolProbes() {
	d.waitFor("recent local ingress probes", 90*time.Second, func() bool {
		domains, ok := d.ingressGet(domainsPath).([]any)
		require(ok && len(domains) == 4, "expected the four local pool hosts")
		seen := map[string]bool{}
		for _, item := range domains {
			row := obj(item)
			host := str(row, "host")
			kind := map[string]string{poolAPI: "api", poolAPI2: "api", poolPay: "cashier", poolPay2: "cashier"}[host]
			require(kind != "" && !seen[host] && row["kind"] == kind && row["edge"] == "main" && row["in_pool"] == true, "unexpected local pool membership")
			seen[host] = true
			checks := map[string]bool{}
			for _, v := range ingressList(row["probes"]) {
				probe := obj(v)
				name := str(probe, "check")
				at, err := time.Parse(time.RFC3339Nano, str(probe, "checked_at"))
				age := time.Since(at)
				testOnly := probe["test_only"] == true
				passed, measured := probe["ok"].(bool)
				if err == nil && age >= 0 && age < 10*time.Minute && testOnly == (name == "dns" || name == "tls") && measured {
					checks[name] = passed
				}
			}
			d.evidence(host, checks)
			if !checks["dns"] || !checks["tls"] || !checks["https"] {
				return false
			}
			if _, measured := checks["spa"]; kind == "cashier" && !measured {
				return false
			}
		}
		return true
	})
}

func (d *driver) effective(app, kind, source, layer, host string) {
	q := url.Values{"application_id": {app}, "account_id": {d.required("merchant-account")}}
	d.waitFor("ingress-effective "+kind+" "+host, 10*time.Second, func() bool {
		reply := obj(d.ingressGet("/ingress-effective?" + q.Encode()))
		selected := obj(reply[kind])
		return reply["application_id"] == app && selected["source"] == source && selected["layer"] == layer &&
			selected["host"] == host && selected["origin"] == "https://"+host
	})
}

func (d *driver) appAssignment(app string) object {
	path := assignmentsPath + "?target_type=application&limit=100"
	for {
		page := obj(d.ingressGet(path))
		for _, v := range ingressList(page["items"]) {
			if obj(v)["target_id"] == app {
				return obj(d.ingressGet(assignmentsPath + "/application/" + app))
			}
		}
		cursor, _ := page["next_cursor"].(string)
		if cursor == "" {
			return normalized(object{"control_version": 0})
		}
		path = assignmentsPath + "?target_type=application&limit=100&cursor=" + url.QueryEscape(cursor)
	}
}

func (d *driver) assignPool(label, target, id string, api, cashier []string) {
	d.ingressApproval(label, func() object {
		var current object
		if target == "default" {
			current = obj(d.ingressGet(assignmentsPath + "/default/default"))
		} else {
			current = d.appAssignment(id)
		}
		cmd := object{"target_type": target, "target_id": id, "expected_control_version": current["control_version"], "reason": label}
		for kind, hosts := range map[string][]string{"api_entries": api, "cashier_entries": cashier} {
			if hosts == nil {
				continue
			}
			entries := []object{}
			for _, host := range slices.Sorted(slices.Values(hosts)) {
				row := obj(d.ingressGet(domainsPath + "/" + host))
				entries = append(entries, object{"host": host, "pool_serial": row["pool_serial"], "weight": 100})
			}
			cmd[kind] = entries
		}
		return cmd
	}, nil)
}

func (d *driver) poolOrder(ctx context.Context, host, proto, number string, status int, cashier string) string {
	actual, link := d.submitEPayAt(ctx, proto, host, d.createParams(number, "2.00"))
	require(actual == status, fmt.Sprintf("EPay submit on %s returned HTTP %d, expected %d", host, actual, status))
	if status != http.StatusSeeOther {
		require(link == "", "rejected order returned a link")
		return ""
	}
	require(d.cashierPage(link).origin == "https://"+cashier, "EPay selected the wrong cashier host")
	return link
}

// Check the public route itself within the SLA. Every attempt uses the same
// signed business parameters and merchant number.
func (d *driver) awaitAPI2(number string, finished time.Time) string {
	deadline := finished.Add(5 * time.Second)
	ctx, cancel := context.WithDeadline(d.ctx, deadline)
	defer cancel()
	for time.Now().Before(deadline) {
		status, link := d.submitEPayAt(ctx, "v1", poolAPI2, d.createParams(number, "2.00"))
		if status == http.StatusSeeOther {
			elapsed := time.Since(finished)
			require(elapsed <= 5*time.Second && d.cashierPage(link).origin == "https://"+poolPay, "api2 order missed deadline or selected wrong cashier")
			d.evidence("activation_to_order_ms", elapsed.Milliseconds())
			return link
		}
		require(status == http.StatusMisdirectedRequest, "unexpected response while api2 activates")
		select {
		case <-ctx.Done():
		case <-time.After(40 * time.Millisecond):
		}
	}
	stop("api2 did not create an order within five seconds of execution")
	return ""
}

// An interrupted or failed five-second measurement needs a new transition.
func (d *driver) activatePoolAPI(number string) string {
	d.refreshMarket()
	attemptKey := d.scope + "/api2-attempt"
	attempt := d.value(attemptKey, id)
	label := "启用 api2 " + attempt
	if d.data["ingress/"+d.scope+"/"+label+"/approver2/body"] != nil {
		d.login("operations")
		row := obj(d.ingressGet(domainsPath + "/" + poolAPI2))
		if row["pending_request_id"] == nil {
			if row["state"] == "active" {
				d.emergency("重测前停用 api2 "+attempt, poolAPI2, "disable", "")
			}
			d.waitFor("api2 to stop accepting orders before retry", 10*time.Second, func() bool {
				status, _ := d.submitEPayAt(d.ctx, "v1", poolAPI2, d.createParams(number, "2.00"))
				require(status == 421 || status == 303, "unexpected EPay result before activation retry")
				return status == 421
			})
			attempt = id()
			d.put(attemptKey, attempt)
			label = "启用 api2 " + attempt
		}
	}
	r := d.domainChange(label, poolAPI2, object{"new_state": "active"}, func() {
		d.poolOrder(d.ctx, poolAPI2, "v1", number, 421, "")
	})
	finished, err := time.Parse(time.RFC3339Nano, str(r, "finished_at"))
	check(err)
	return d.awaitAPI2(number, finished)
}

func (d *driver) poolBot(app, host string) {
	text := d.bot("pool-app/"+id(), "/app "+app)
	require(slices.Contains(strings.Split(text, "\n"), "接口地址：https://"+host+"/"), "merchant /app returned the wrong API address")
}

func (d *driver) payPoolOrder(number, link string) {
	t := tradeRun{d: d, proto: "v1", number: number, amount: "2.00"}
	_, _, _, tradeNo := t.readOrderRoute()
	page := d.cashierPage(link)
	if d.cashierGet(d.ctx, cashierPath, page, 200).State != "paid" {
		d.cashier(link, true)
	}
	t.cashierReturn(page, tradeNo)
}

func (d *driver) runDomainPool() {
	app := d.required("app/v1")
	require(app != d.required("app/v2"), "domain-pool requires two distinct merchant applications")
	d.step("本机池、默认分配与探测", func() {
		d.poolProbes()
		for host, weight := range map[string]int64{poolAPI: 100, poolPay: 100, poolAPI2: 0, poolPay2: 0} {
			row := obj(d.ingressGet(domainsPath + "/" + host))
			state := str(row, "state")
			require(num(row, "default_weight") == weight && row["exclusive"] == false &&
				(weight > 0 && state == "active" || weight == 0 && (state == "inactive" || state == "disabled")), "unexpected starting state for "+host)
		}
		assignment := d.appAssignment(app)
		for _, key := range []string{"api_entries", "cashier_entries"} {
			entries, _ := assignment[key].([]any)
			require(len(entries) == 0, "demo application already has an ingress override")
		}
		d.effective(app, "api", "default", "default", poolAPI)
		d.effective(app, "cashier", "default", "default", poolPay)
	})
	t := d.trade("主域名", "v1")
	mainKey := d.scope + "/" + t.name
	t.paid(1)
	t.notify()
	t.step("验签商户回跳", func() {
		page := d.cashierPage(d.required("submit-link/" + mainKey))
		require(page.origin == "https://"+poolPay, "unexpected initial cashier host")
		t.cashierReturn(page, d.required("trade-no/"+mainKey))
	})
	t.release()

	prefix := d.scope + "/"
	rotation := d.key(prefix + "rotation-order")
	reissue := d.key(prefix + "reissue-order")
	d.step("准备收银台备用域名", func() {
		d.domainChange("启用 pay2", poolPay2, object{"new_state": "active"}, nil)
	})
	d.step("启用 api2 与五秒建单", func() {
		d.value(prefix+"rotation-link", func() string { return d.activatePoolAPI(rotation) })
	})
	d.step("保存待重签链接并加入备用收银台", func() {
		// Issue before pay2 joins the default assignment.
		d.value(prefix+"original-link", func() string { return d.poolOrder(d.ctx, poolAPI, "v1", reissue, 303, poolPay) })
		d.assignPool("默认分配加入 pay2", "default", "default", []string{poolAPI}, []string{poolPay, poolPay2})
	})
	d.step("单人 drain、新链接与旧链接付款回跳", func() {
		d.emergency("排空 pay", poolPay, "drain", "")
		d.effective(app, "cashier", "default", "default", poolPay2)
		newOrder := d.key(prefix + "drain-order")
		newLink := d.value(prefix+"drain-link", func() string { return d.poolOrder(d.ctx, poolAPI, "v1", newOrder, 303, poolPay2) })
		d.payPoolOrder(rotation, d.required(prefix+"rotation-link"))
		d.payPoolOrder(newOrder, newLink)
	})
	d.step("停用 pay、旧链接 410 与原单重签", func() {
		d.emergency("停用 pay", poolPay, "disable", "")
		old := d.cashierPage(d.required(prefix + "original-link"))
		d.waitFor("disabled cashier envelope 410", 10*time.Second, func() bool {
			code, _ := d.cashierResult(d.ctx, cashierPath, old)
			require(code == 200 || code == 410, "unexpected cashier status before disable propagated")
			return code == 410
		})
		order := tradeRun{d: d, proto: "v1", number: reissue}
		before, _, _, tradeNo := order.readOrderRoute()
		link := d.poolOrder(d.ctx, poolAPI, "v1", reissue, 303, poolPay2)
		after, _, _, newTradeNo := order.readOrderRoute()
		require(before == after && tradeNo == newTradeNo && old.token != d.cashierPage(link).token, "reissue must mint a new link for the same order")
		d.payPoolOrder(reissue, link)
	})
	d.step("最后一个默认收银台受到保护", func() { d.emergency("尝试停用最后的 pay2", poolPay2, "disable", lastActive) })
	d.step("应用专属接口、另一应用拒绝与 bot 地址", func() {
		d.domainChange("设置 api2 专属", poolAPI2, object{"new_exclusive": true}, nil)
		d.assignPool("应用分配 api2", "application", app, []string{poolAPI2}, nil)
		d.effective(app, "api", "application", "application", poolAPI2)
		number := d.key(prefix + "exclusive-order")
		link := d.poolOrder(d.ctx, poolAPI2, "v1", number, 303, poolPay2)
		d.poolOrder(d.ctx, poolAPI2, "v2", d.key(prefix+"other-order"), 421, "")
		d.poolBot(app, poolAPI2)
		d.payPoolOrder(number, link)
		usage := obj(d.ingressGet(domainsPath + "/" + poolAPI2 + "/usage"))
		require(slices.ContainsFunc(ingressList(usage["items"]), func(v any) bool { return obj(v)["application_id"] == app && num(obj(v), "requests") > 0 }), "missing application usage on api2")
	})
	d.step("停用专属接口、回落建单与 bot 地址", func() {
		d.emergency("停用专属 api2", poolAPI2, "disable", "")
		d.effective(app, "api", "fallback", "default", poolAPI)
		d.poolBot(app, poolAPI)
		number := d.key(prefix + "fallback-order")
		link := d.poolOrder(d.ctx, poolAPI, "v1", number, 303, poolPay2)
		d.payPoolOrder(number, link)
	})
	d.step("未知主机 421 与错误类别 404", func() {
		d.poolOrder(d.ctx, "unknown.aipay.test", "v1", rotation, 421, "")
		page := d.cashierPage(d.required(prefix + "original-link"))
		page.origin = "https://" + poolAPI
		res := d.cashierRequest(d.ctx, http.MethodGet, cashierPath, page, "")
		defer res.Body.Close()
		require(res.StatusCode == 404, "cashier API on API host must return HTTP 404")
	})
	d.step("恢复默认路由与应用分配", func() {
		d.domainChange("恢复 pay", poolPay, object{"new_state": "active"}, nil)
		d.assignPool("恢复默认分配", "default", "default", []string{poolAPI}, []string{poolPay})
		d.assignPool("清除应用覆盖", "application", app, nil, nil)
		d.domainChange("取消 api2 专属", poolAPI2, object{"new_exclusive": false}, nil)
		d.emergency("停用备用 pay2", poolPay2, "disable", "")
		d.effective(app, "api", "default", "default", poolAPI)
		d.effective(app, "cashier", "default", "default", poolPay)
	})
}
