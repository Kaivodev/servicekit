package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	invitePlatform = "https://staff.example.test"
	inviteSeller   = "https://seller.example.test"
	inviteMerchant = "https://merchant.example.test"
)

type fakeInvitation struct {
	id, delivery, token, message string
	status, version              int
	expiry                       time.Time
}

type invitationCluster struct {
	t                                                 *testing.T
	k                                                 *kubeEnvironment
	dir                                               string
	req                                               invitationRequest
	account                                           string
	backend, iam                                      map[string]string
	byKey                                             map[string]*fakeInvitation
	current                                           *fakeInvitation
	approver                                          string
	protected, conflict, deleteFailed                 bool
	inspect                                           func(http.ResponseWriter, object) int
	creates, approvals, revokes, inspections, deletes int
	approvalKeys                                      []string
}

func newInvitationCluster(t *testing.T, kind string) *invitationCluster {
	t.Helper()
	k := fakeKube(t)
	k.namespaces["sim"] = "invite-sim"
	t.Setenv(publicOriginKey, inviteMerchant)
	t.Setenv("DEMO_TEST_VALUE", "postgres://iam@business-pg-rw:5432/aipay_iam?sslmode=require")
	f := &invitationCluster{t: t, k: k, dir: filepath.Join(t.TempDir(), "demo-k8s"),
		req: invitationRequest{Kind: kind, Email: "Invitee@Example.test"}, account: id(), approver: "second",
		backend: map[string]string{"AIPAY_ENVIRONMENT": "development", "AIPAY_TOTP_ENROLLMENT_ORIGIN": inviteMerchant,
			"AIPAY_PLATFORM_ORIGIN": invitePlatform, "AIPAY_SELLER_ORIGIN": inviteSeller, "AIPAY_TELEGRAM_MANAGED": "true"},
		iam:   map[string]string{"AIPAY_ENVIRONMENT": "development", "AIPAY_IAM_EMAIL_SMTP_ADDR": "mailpit.invite-sim.svc:1025"},
		byKey: map[string]*fakeInvitation{}}
	if kind == "platform" {
		f.req.Roles = []string{"support", "operations"}
	}
	f.configs()
	d := f.driver()
	d.put("step/setup/"+merchantActivationStep, result{Status: "ok"})
	d.put("seller-account", f.account)
	sellerEmail := "setup@example.test"
	if kind == "seller" {
		sellerEmail = strings.ToLower(f.req.Email)
	}
	d.put("seller-email", sellerEmail)
	// A completed legacy setup, without newer demo settings or invite keys.
	for admin, user := range map[string]string{"admin1": "first", "admin2": "second"} {
		d.put("user/"+admin, user)
		d.password(admin)
		d.credential(admin)
		d.put("session-until/"+admin, time.Now().Add(time.Hour))
		d.put("cookies/"+admin, map[string]string{"__Host-kaivo_platform_session": user})
	}
	d.put("cookies/seller", map[string]string{"__Host-kaivo_seller_session": "setup-seller-session"})
	k.launchForward = func(_ context.Context, ns, svc string, mappings []string) (*forward, error) {
		want := map[string][]string{"backend": {"1:8081", "2:8082"}, "mailpit": {"3:8025"}, "business-pg-rw": {"5:5432"}}
		spec, ok := want[svc]
		if !ok || (ns == k.namespaces["sim"]) != (svc == "mailpit") || len(spec) != len(mappings) {
			t.Fatalf("unexpected forward %s %s %v", ns, svc, mappings)
		}
		for i, m := range spec {
			offset, port, _ := strings.Cut(m, ":")
			n, _ := strconv.Atoi(offset)
			if mappings[i] != fmt.Sprintf("%d:%s", k.base+n, port) {
				t.Fatal("wrong listener mapping")
			}
		}
		done := make(chan struct{})
		return &forward{done: done, signal: func(syscall.Signal) { close(done) }}, nil
	}
	k.readEvidence = func(_ context.Context, cfg *pgx.ConnConfig, source, sql string, args ...any) ([]object, error) {
		v := f.current
		if k.forwards["business-pg-rw"] == nil || cfg.User != "iam" || cfg.RuntimeParams["default_transaction_read_only"] != "on" || v == nil || args[0] != v.id {
			t.Fatal("invalid invitation evidence")
		}
		switch source {
		case "iam_email_outbox":
			if sql != "SELECT id FROM iam_email_outbox WHERE invitation_id=$1 AND recipient=$2 AND kind='invitation'" || args[1] != strings.ToLower(f.req.Email) {
				t.Fatal("unscoped outbox read")
			}
			return []object{{"id": v.delivery}}, nil
		case "iam_invitations":
			if sql != "SELECT status, version, expires_at FROM iam_invitations WHERE id=$1" {
				t.Fatal("unscoped status read")
			}
			return []object{{"status": json.Number(strconv.Itoa(v.status)), "version": json.Number(strconv.Itoa(v.version)), "expires_at": v.expiry.Format(time.RFC3339Nano)}}, nil
		default:
			t.Fatal("unexpected evidence source", source)
			return nil, nil
		}
	}

	// Exercise HTTP over real TLS. Only the three allowed HTTP listeners can
	// reach the test server. Channel handoffs synchronize the fake IAM state.
	dispatch, finished := make(chan struct{}, 1), make(chan struct{}, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-dispatch
		defer func() { finished <- struct{}{} }()
		f.serve(w, r)
	}))
	t.Cleanup(srv.Close)
	fakeForwardHTTP(t, func(r *http.Request) (*http.Response, error) {
		service := k.serviceByAddress[r.URL.Host]
		hosts := map[string]string{k.local(1): strings.TrimPrefix(invitePlatform, "https://"), k.local(2): strings.TrimPrefix(inviteSeller, "https://"), k.local(3): k.local(3)}
		if hosts[r.URL.Host] == "" || hosts[r.URL.Host] != r.Host || service != "backend" && service != "mailpit" {
			t.Fatalf("unexpected HTTP listener %s", r.URL.Host)
		}
		out := r.Clone(r.Context())
		out.URL.Scheme, out.URL.Host = "https", strings.TrimPrefix(srv.URL, "https://")
		dispatch <- struct{}{}
		res, err := srv.Client().Transport.RoundTrip(out)
		if err == nil {
			<-finished
		}
		return res, err
	})
	return f
}

func (f *invitationCluster) driver() *driver {
	d := driverAt(filepath.Dir(f.dir), "", "invite", f.dir)
	d.demoEnvironment = f.k
	d.ctx = f.t.Context()
	return d
}

func (f *invitationCluster) configs() {
	for name, data := range map[string]map[string]string{"backend": f.backend, "iam": f.iam} {
		check(atomic(filepath.Join(f.k.dir, "kaivo-business_"+name+"-config.json"), encoded(object{"data": data})))
	}
}

func (f *invitationCluster) serve(w http.ResponseWriter, r *http.Request) {
	t := f.t
	w.Header().Set("X-Request-ID", f.req.Email)
	if strings.HasPrefix(r.URL.Path, "/api/v1/message") {
		f.mail(w, r)
		return
	}
	portal := "/api/v1/platform"
	if r.Host == strings.TrimPrefix(inviteSeller, "https://") {
		portal = "/api/v1/seller"
	}
	path, ok := strings.CutPrefix(r.URL.Path, portal)
	if !ok || r.Method != "GET" && r.Header.Get("Origin") != "https://"+r.Host {
		t.Error("wrong portal origin or route")
		return
	}
	session := ""
	if cookie, err := r.Cookie("__Host-kaivo_platform_session"); err == nil {
		session = cookie.Value
	}
	if _, err := r.Cookie("__Host-kaivo_seller_session"); err == nil {
		t.Error("used seller session")
	}
	var body, data object
	if r.Method != "GET" {
		if json.NewDecoder(r.Body).Decode(&body) != nil || r.Header.Get("X-CSRF-Token") != "csrf" || !canonicalID(r.Header.Get("Idempotency-Key")) {
			t.Error("invalid portal command")
			return
		}
	}
	v := f.current
	code := 200
	switch {
	case r.Method == "GET" && path == "/auth/csrf":
		if session == "" {
			if len(r.Cookies()) != 0 {
				t.Error("inspection browser inherited cookies")
			}
			http.SetCookie(w, &http.Cookie{Name: "__Host-csrf", Value: "private-inspect-cookie", Secure: true, Path: "/"})
		}
		data = object{"token": "csrf"}
	case r.Method == "POST" && (path == "/invitations/platform-staff" || path == "/invitations/sellers"):
		if session != "first" || portal != "/api/v1/platform" || body["email"] != strings.ToLower(f.req.Email) {
			t.Error("invalid create identity or recipient")
		}
		if f.req.Kind == "seller" {
			if path != "/invitations/sellers" || body["seller_account_id"] != f.account {
				t.Error("wrong seller invitation")
			}
		} else {
			roles := slices.Clone(f.req.Roles)
			slices.Sort(roles)
			if path != "/invitations/platform-staff" || !bytes.Equal(encoded(body["platform_roles"]), encoded(roles)) {
				t.Error("wrong requested roles")
			}
		}
		key := r.Header.Get("Idempotency-Key")
		v = f.byKey[key]
		if v == nil {
			if f.current != nil && f.current.status <= 2 && f.current.expiry.After(time.Now()) {
				t.Error("created a second live invitation")
			}
			v = &fakeInvitation{id: id(), delivery: id(), message: id(), token: b64.EncodeToString(random(32)), status: 2, version: 7, expiry: time.Now().UTC().Add(time.Hour)}
			if f.protected {
				v.status = 1
			}
			f.byKey[key], f.current = v, v
			f.creates++
		}
		status := "pending"
		if f.protected {
			status = "pending_approval"
		}
		data = object{"id": v.id, "email": strings.ToLower(f.req.Email), "invited_by": "first", "status": status, "version": 7, "seller_account_id": f.account, "extra": v.token}
	case v != nil && r.Method == "POST" && path == "/invitations/"+v.id+"/approvals":
		if session != "second" || body["expected_version"] != float64(7) {
			t.Error("invalid approval")
		}
		f.approvals++
		f.approvalKeys = append(f.approvalKeys, r.Header.Get("Idempotency-Key"))
		data = object{"id": v.id, "approved_by": f.approver, "status": "pending"}
		v.status, v.version = 2, 8
	case v != nil && r.Method == "DELETE" && path == "/invitations/"+v.id:
		if session != "first" || len(body) != 1 || body["expected_version"] != float64(v.version) || v.status > 2 || !v.expiry.After(time.Now()) {
			t.Error("invalid revocation")
		}
		if f.conflict {
			code = 409
		} else {
			f.revokes++
			v.status, v.version = 4, v.version+1
			data = object{"id": v.id, "status": "revoked"}
		}
	case r.Method == "POST" && path == "/auth/invitations/inspect":
		w.Header().Set("X-Request-ID", v.token)
		csrf, err := r.Cookie("__Host-csrf")
		if session != "" || err != nil || csrf.Value != "private-inspect-cookie" || body["token"] != v.token || portal != "/api/v1/"+f.req.Kind {
			t.Error("wrong anonymous inspection context")
		}
		http.SetCookie(w, &http.Cookie{Name: "__Host-inspection", Value: v.token, Path: "/", Secure: true})
		f.inspections++
		data = object{"email": strings.ToLower(f.req.Email), "expires_at": v.expiry}
		if f.req.Kind == "platform" {
			data["kind"], data["platform_roles"] = "platform_staff", f.req.Roles
		} else {
			data["kind"], data["seller_account_id"] = "seller", f.account
		}
		if f.inspect != nil {
			code = f.inspect(w, data)
		}
	default:
		t.Errorf("unexpected portal operation %s %s", r.Method, path)
		return
	}
	w.Write(encoded(object{"code": code, "data": data, "msg": f.req.Email}))
}

func (f *invitationCluster) mail(w http.ResponseWriter, r *http.Request) {
	v := f.current
	email := strings.ToLower(f.req.Email)
	switch {
	case r.Method == "GET" && r.URL.Path == "/api/v1/messages":
		message := object{"ID": v.message, "MessageID": v.delivery + "@iam", "To": []object{{"Address": email}}}
		switch r.URL.Query().Get("start") {
		case "0":
			message["ID"], message["MessageID"] = "unrelated", id()+"@iam"
		case "1":
		default:
			f.t.Error("bad Mailpit pagination")
		}
		w.Write(encoded(object{"total": 2, "messages": []object{message}}))
	case r.Method == "GET" && r.URL.Path == "/api/v1/message/"+v.message:
		w.Write(encoded(object{"Text": string(encoded(iamMail{To: email, Subject: invitationSubject, Body: "token：" + v.token}))}))
	case r.Method == "DELETE" && r.URL.Path == "/api/v1/messages":
		var body map[string][]string
		if json.NewDecoder(r.Body).Decode(&body) != nil || !reflect.DeepEqual(body, map[string][]string{"IDs": {v.message}}) {
			f.t.Error("bad Mailpit deletion")
		}
		if _, err := os.Stat(filepath.Join(f.dir, "invitations", v.id+".json")); err != nil {
			f.t.Error("deleted mail before handoff")
		}
		f.deletes++
		if f.deleteFailed {
			w.WriteHeader(500)
			w.Write([]byte(email + v.token))
		} else {
			w.WriteHeader(204)
		}
	default:
		f.t.Errorf("unexpected Mailpit operation %s %s", r.Method, r.URL.Path)
	}
}

func (f *invitationCluster) run(reissue bool) (stdout, stderr, msg string) {
	t := f.t
	t.Helper()
	d := f.driver()
	d.active = &result{} // Inspect trace content even though the CLI does not report.
	before := file(filepath.Join(f.dir, "state.json"))
	logDir := t.TempDir()
	out, err := os.Create(filepath.Join(logDir, "out"))
	check(err)
	log, err := os.Create(filepath.Join(logDir, "err"))
	check(err)
	savedOut, savedErr := os.Stdout, os.Stderr
	func() {
		os.Stdout, os.Stderr = out, log
		defer func() { os.Stdout, os.Stderr = savedOut, savedErr }()
		defer f.k.closeForwards()
		msg = failureText(func() { d.kubeInvite(f.k, f.req, reissue) })
	}()
	out.Close()
	log.Close()
	stdout, stderr = string(file(out.Name())), string(file(log.Name()))
	after := file(filepath.Join(f.dir, "state.json"))
	for _, s := range []string{f.req.Email, strings.ToLower(f.req.Email)} {
		if bytes.Count(after, []byte(s)) > bytes.Count(before, []byte(s)) || strings.Contains(stdout+stderr+msg+string(encoded(d.active)), s) {
			t.Fatal("recipient escaped private handoff")
		}
	}
	for _, v := range f.byKey {
		if strings.Contains(string(after)+stdout+stderr+msg+string(encoded(d.active)), v.token) {
			t.Fatal("token escaped private handoff")
		}
	}
	if _, err := os.Stat(filepath.Join(f.dir, "reports")); !os.IsNotExist(err) {
		t.Fatal("invite wrote a report")
	}
	if strings.Contains(string(after), "private-inspect-cookie") {
		t.Fatal("anonymous cookie checkpointed")
	}
	return
}

func (f *invitationCluster) publish(reissue bool) string {
	f.t.Helper()
	out, err, msg := f.run(reissue)
	if msg != "" || err != "" {
		f.t.Fatalf("publication failed: %q %q", msg, err)
	}
	path := filepath.Join(f.dir, "invitations", f.current.id+".json")
	if out != path+"\n" {
		f.t.Fatal("stdout must contain only the handoff path")
	}
	return path
}

func TestKubeInviteHandoff(t *testing.T) {
	for _, kind := range []string{"platform", "seller"} {
		t.Run(kind, func(t *testing.T) {
			f := newInvitationCluster(t, kind)
			if kind == "seller" {
				f.iam["AIPAY_IAM_EMAIL_SMTP_ADDR"] = "mailpit.invite-sim.svc.cluster.local:1025"
				f.configs()
			}
			path := f.publish(false)
			var handoff invitationFile
			decode(file(path), &handoff)
			wantOrigin := invitePlatform
			if kind == "seller" {
				wantOrigin = inviteSeller
			}
			if handoff.InvitationID != f.current.id || handoff.Token != f.current.token || handoff.Kind != kind ||
				handoff.Email != strings.ToLower(f.req.Email) || handoff.Origin != wantOrigin || handoff.ExpiresAt == nil || !handoff.ExpiresAt.Equal(f.current.expiry) ||
				f.creates != 1 || f.approvals != 0 || f.inspections != 1 || f.deletes != 1 {
				t.Fatal("incorrect handoff")
			}
			for name, mode := range map[string]fs.FileMode{path: 0600, filepath.Dir(path): 0700} {
				info, err := os.Stat(name)
				if err != nil || info.Mode().Perm() != mode {
					t.Fatal("wrong handoff permissions")
				}
			}
			calls := strings.Split(strings.TrimSpace(string(file(filepath.Join(f.k.dir, "calls")))), "\n")
			var resources []string
			for _, line := range calls {
				var args []string
				decode([]byte(line), &args)
				if len(args) != 7 || !slices.Equal(args[:3], []string{"-n", "kaivo-business", "get"}) {
					t.Fatal("unexpected kubectl operation")
				}
				resources = append(resources, args[3]+"/"+args[4])
			}
			if !slices.Equal(resources, []string{"configmap/backend-config", "configmap/iam-config", "secret/pg-iam"}) {
				t.Fatal("unexpected kubectl resources", resources)
			}
			if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
				t.Fatal("extra handoff file")
			}
		})
	}
}

func TestKubeInviteIndependentApprovalAndReplay(t *testing.T) {
	f := newInvitationCluster(t, "platform")
	f.req.Roles = []string{"administrator"}
	f.protected = true
	f.approver = "first"
	out, _, msg := f.run(false)
	if out != "" || !strings.Contains(msg, "approval mismatch") || f.approvals != 1 || f.inspections != 0 {
		t.Fatal("same-person approval allowed")
	}
	d := f.driver()
	_, _, prior := d.prepareInvitationRequest(f.req, false)
	if prior.ID != f.current.id || prior.Published {
		t.Fatal("creation was not checkpointed before approval")
	}
	if entries, _ := os.ReadDir(filepath.Join(f.dir, "invitations")); len(entries) != 0 {
		t.Fatal("published a rejected approval")
	}
	f.approver = "second"
	f.publish(false)
	if f.creates != 1 || f.approvals != 2 || f.approvalKeys[0] != f.approvalKeys[1] {
		t.Fatal("retry changed creation or approval keys")
	}
}

func TestKubeInvitePreconditions(t *testing.T) {
	tests := []struct {
		name, kind, want string
		change           func(*invitationCluster)
		reissue, local   bool
	}{
		{"incomplete setup", "platform", "complete demo setup", func(f *invitationCluster) {
			f.driver().put("step/setup/"+merchantActivationStep, result{Status: "failed"})
		}, false, true},
		{"missing administrator", "platform", "authenticator", func(f *invitationCluster) { d := f.driver(); delete(d.data, "authenticator/admin2"); d.save() }, false, true},
		{"other seller", "seller", "setup seller", func(f *invitationCluster) { f.req.Email = "other@example.test" }, false, true},
		{"no prior invitation", "platform", "previous invitation", nil, true, true},
		{"unsafe directory", "platform", "mode 0700", func(f *invitationCluster) {
			check(os.Mkdir(filepath.Join(f.dir, "invitations"), 0700))
			check(os.Chmod(filepath.Join(f.dir, "invitations"), 0755))
		}, false, true},
		{"backend environment", "platform", "backend AIPAY_ENVIRONMENT", func(f *invitationCluster) { f.backend["AIPAY_ENVIRONMENT"] = "Development" }, false, false},
		{"iam environment", "platform", "iam AIPAY_ENVIRONMENT", func(f *invitationCluster) { f.iam["AIPAY_ENVIRONMENT"] = "production" }, false, false},
		{"smtp host", "platform", "AIPAY_IAM_EMAIL_SMTP_ADDR", func(f *invitationCluster) { f.iam["AIPAY_IAM_EMAIL_SMTP_ADDR"] = "mailpit.other.svc:1025" }, false, false},
		{"smtp port", "platform", "AIPAY_IAM_EMAIL_SMTP_ADDR", func(f *invitationCluster) { f.iam["AIPAY_IAM_EMAIL_SMTP_ADDR"] = "mailpit.invite-sim.svc:25" }, false, false},
		{"directory sender", "platform", "AIPAY_IAM_EMAIL_DIRECTORY", func(f *invitationCluster) { f.iam["AIPAY_IAM_EMAIL_DIRECTORY"] = "/mail" }, false, false},
		{"empty directory setting", "platform", "AIPAY_IAM_EMAIL_DIRECTORY", func(f *invitationCluster) { f.iam["AIPAY_IAM_EMAIL_DIRECTORY"] = "" }, false, false},
		{"missing public origin", "platform", publicOriginKey, func(f *invitationCluster) { check(os.Unsetenv(publicOriginKey)) }, false, false},
		{"http public origin", "platform", publicOriginKey, func(f *invitationCluster) { f.t.Setenv(publicOriginKey, "http://merchant.invite.svc.cluster.local") }, false, false},
		{"different merchant", "platform", publicOriginKey, func(f *invitationCluster) { f.t.Setenv(publicOriginKey, "https://another.example.test") }, false, false},
		{"defaulted platform", "platform", "AIPAY_PLATFORM_ORIGIN", func(f *invitationCluster) { delete(f.backend, "AIPAY_PLATFORM_ORIGIN") }, false, false},
		{"defaulted seller", "seller", "AIPAY_SELLER_ORIGIN", func(f *invitationCluster) { delete(f.backend, "AIPAY_SELLER_ORIGIN") }, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newInvitationCluster(t, tc.kind)
			if tc.change != nil {
				tc.change(f)
			}
			f.configs()
			before := file(filepath.Join(f.dir, "state.json"))
			f.k.launchForward = func(context.Context, string, string, []string) (*forward, error) {
				t.Fatal("forward before preconditions")
				return nil, nil
			}
			out, stderr, msg := f.run(tc.reissue)
			if out != "" || stderr != "" || !strings.Contains(msg, tc.want) || !bytes.Equal(before, file(filepath.Join(f.dir, "state.json"))) {
				t.Fatal("precondition failed to stop before writes:", msg)
			}
			for _, entry := range []string{"driver.lock", "invitations", "reports"} {
				if entry == "invitations" && tc.name == "unsafe directory" {
					continue
				}
				if _, err := os.Lstat(filepath.Join(f.dir, entry)); !os.IsNotExist(err) {
					t.Fatal("preflight created", entry)
				}
			}
			if tc.local {
				if _, err := os.Stat(filepath.Join(f.k.dir, "calls")); !os.IsNotExist(err) {
					t.Fatal("unexpected kubectl call")
				}
			}
		})
	}
}

func TestKubeInviteCLIArguments(t *testing.T) {
	t.Setenv("AIPAY_DEMO_TARGET", "k8s")
	root := t.TempDir()
	for _, args := range [][]string{{}, {"platform"}, {"platform", "--reissue"}, {"platform", "a@b"}, {"seller", "--reissue"}, {"seller", "a@b", "--reissue"}} {
		err := execute(append([]string{root, ".", "invite"}, args...))
		if err == nil || strings.Contains(err.Error(), "complete demo setup") {
			t.Fatalf("invalid arguments reached setup: %v", args)
		}
	}
	for _, kind := range []string{"seller", "platform"} {
		args := []string{root, ".", "invite", kind, "--reissue", "a@b"}
		if kind == "platform" {
			args = append(args, "support")
		}
		if err := execute(args); err == nil || !strings.Contains(err.Error(), "complete demo setup") {
			t.Fatal("valid reissue syntax rejected", err)
		}
	}
	t.Setenv("AIPAY_DEMO_TARGET", "native")
	if err := execute([]string{root, ".", "invite", "seller", "--reissue", "a@b"}); err == nil || err.Error() != "invalid invitation email" {
		t.Fatal("native flag behavior changed", err)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatal("invalid invocation created a directory")
	}
}

func TestKubeInviteInspectionFailures(t *testing.T) {
	for _, name := range []string{"recipient", "roles", "kind", "account", "expired", "http401", "business401"} {
		t.Run(name, func(t *testing.T) {
			kind := "platform"
			if name == "account" {
				kind = "seller"
			}
			f := newInvitationCluster(t, kind)
			f.inspect = func(w http.ResponseWriter, v object) int {
				switch name {
				case "recipient":
					v["email"] = "different@example.test"
				case "roles":
					v["platform_roles"] = []string{"support", "support"}
				case "kind":
					v["kind"] = "seller"
				case "account":
					v["seller_account_id"] = id()
				case "expired":
					v["expires_at"] = time.Now().Add(-time.Second)
				case "http401":
					w.WriteHeader(401)
				case "business401":
					return 401
				}
				return 200
			}
			out, stderr, msg := f.run(false)
			files, err := os.ReadDir(filepath.Join(f.dir, "invitations"))
			if out != "" || stderr != "" || !strings.Contains(msg, "no live link") || err != nil || len(files) != 0 || f.deletes != 0 {
				t.Fatal("published or deleted on failed inspection", msg)
			}
		})
	}
}

func TestKubeInviteRepeat(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		past   bool
	}{
		{"live", 2, false}, {"accepted", 3, true}, {"revoked", 4, false}, {"expired", 1, true}, {"expired", 2, true}, {"expired", 5, false},
	} {
		t.Run(fmt.Sprintf("%s-%d", tc.name, tc.status), func(t *testing.T) {
			f := newInvitationCluster(t, "platform")
			path := f.publish(false)
			original := file(path)
			f.current.status = tc.status
			if tc.past {
				f.current.expiry = time.Now().Add(-time.Minute)
			}
			slices.Reverse(f.req.Roles)
			f.req.Email = strings.ToLower(f.req.Email)
			out, _, msg := f.run(false)
			if out != "" || !strings.Contains(msg, tc.name) || !strings.Contains(msg, path) || (tc.name != "live" && !strings.Contains(msg, "--reissue")) {
				t.Fatal("wrong repeat diagnostic", msg)
			}
			if tc.name == "live" && msg != "invitation already published and still live: "+path {
				t.Fatal("wrong live message", msg)
			}
			if tc.name == "accepted" {
				_, _, msg = f.run(true)
				if !strings.Contains(msg, "admin portal") {
					t.Fatal("accepted invitation reissued")
				}
			}
			if f.creates != 1 || f.inspections != 1 || f.revokes != 0 || !bytes.Equal(original, file(path)) {
				t.Fatal("duplicate changed published handoff")
			}
		})
	}
}

func TestKubeInviteReissue(t *testing.T) {
	for _, stage := range []string{"pending", "awaiting approval", "expired", "revoked", "after rename", "between link and unlink", "lost checkpoint", "lost create response", "saved replacement ID", "unpublished", "conflict", "archive collision"} {
		t.Run(stage, func(t *testing.T) {
			f := newInvitationCluster(t, "platform")
			path := f.publish(false)
			old := f.current
			content := file(path)
			archive := strings.TrimSuffix(path, ".json") + ".superseded.json"
			wantRevokes := 1
			switch stage {
			case "awaiting approval":
				old.status = 1
			case "expired":
				old.expiry = time.Now().Add(-time.Hour)
				wantRevokes = 0
			case "revoked":
				old.status = 4
				wantRevokes = 0
			case "after rename":
				old.status = 4
				check(os.Rename(path, archive))
				wantRevokes = 0
			case "between link and unlink":
				old.status = 4
				check(os.Link(path, archive))
				wantRevokes = 0
			case "lost checkpoint":
				d := f.driver()
				_, key, _ := d.prepareInvitationRequest(f.req, false)
				delete(d.data, key)
				d.save()
			case "lost create response", "saved replacement ID":
				old.status = 4
				check(os.Rename(path, archive))
				d := f.driver()
				_, key, _ := d.prepareInvitationRequest(f.req, false)
				keys := invitationCheckpoint{CreateKey: id(), ApprovalKey: id(), Replacing: true}
				d.put(key, keys)
				f.byKey[keys.CreateKey] = &fakeInvitation{id: id(), delivery: id(), message: id(), token: b64.EncodeToString(random(32)), status: 2, version: 7, expiry: time.Now().UTC().Add(time.Hour)}
				f.current = f.byKey[keys.CreateKey]
				if stage == "saved replacement ID" {
					keys.ID = f.current.id
					d.put(key, keys)
				}
				f.creates++
				wantRevokes = 0
			case "unpublished":
				d := f.driver()
				_, key, prior := d.prepareInvitationRequest(f.req, false)
				prior.Published = false
				d.put(key, prior)
				check(os.Remove(path))
			case "conflict":
				f.conflict = true
			case "archive collision":
				check(os.WriteFile(archive, []byte("different file"), 0600))
			}
			if stage == "conflict" || stage == "archive collision" {
				out, _, msg := f.run(true)
				if out != "" || msg == "" || f.creates != 1 || !bytes.Equal(file(path), content) {
					t.Fatal("reissued despite failure")
				}
				if stage == "conflict" && (!strings.Contains(msg, "version conflict") || !strings.Contains(strings.ToLower(msg), "rerun") || old.status != 2) {
					t.Fatal("conflict lost", msg)
				}
				if stage == "archive collision" && (string(file(archive)) != "different file" || old.status != 2 || f.revokes != 0) {
					t.Fatal("overwrote archive")
				}
				return
			}
			newPath := f.publish(true)
			if newPath == path || f.creates != 2 || f.revokes != wantRevokes || f.current.status != 2 || old.status != 4 && old.expiry.After(time.Now()) {
				t.Fatal("replacement did not leave exactly one live invitation")
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("old canonical file survived")
			}
			if stage != "unpublished" {
				st, err := os.Stat(archive)
				if err != nil || st.Mode().Perm() != 0600 || !bytes.Equal(content, file(archive)) {
					t.Fatal("old handoff not preserved")
				}
			}
			if _, _, msg := f.run(false); msg != "invitation already published and still live: "+newPath {
				t.Fatal("did not recognize replacement", msg)
			}
		})
	}
}

func TestKubeInviteReissueAfterFailedExport(t *testing.T) {
	f := newInvitationCluster(t, "platform")
	original := f.publish(false)
	f.inspect = func(http.ResponseWriter, object) int { return http.StatusUnauthorized }
	out, _, msg := f.run(true)
	if out != "" || !strings.Contains(msg, "no live link") || f.revokes != 1 {
		t.Fatal("failed inspection published a replacement")
	}
	failed := f.current
	if _, err := os.Stat(filepath.Join(filepath.Dir(original), failed.id+".json")); !os.IsNotExist(err) {
		t.Fatal("unexpected replacement file")
	}
	f.inspect = nil
	f.publish(true)
	if f.creates != 3 || f.revokes != 2 || failed.status != 4 {
		t.Fatal("could not replace the unpublished invitation")
	}
}

func TestKubeInviteMailCleanupRetry(t *testing.T) {
	f := newInvitationCluster(t, "platform")
	f.deleteFailed = true
	out, stderr, msg := f.run(false)
	if msg != "" || len(strings.Split(strings.TrimSpace(stderr), "\n")) != 1 || !strings.Contains(stderr, "Warning") || f.deletes != 1 {
		t.Fatal("cleanup failure did not warn and succeed")
	}
	path := strings.TrimSuffix(out, "\n")
	content := file(path)
	f.deleteFailed = false
	_, stderr, msg = f.run(false)
	if !strings.Contains(msg, path) || stderr != "" || f.deletes != 2 || !bytes.Equal(file(path), content) {
		t.Fatal("cleanup retry changed handoff")
	}
}

func TestKubeInviteMailLookup(t *testing.T) {
	for _, tc := range []string{"no mail", "missing Mailpit ID", "conflicting copies", "wrong envelope recipient", "wrong body recipient", "wrong subject"} {
		t.Run(tc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				k := fakeKube(t)
				delivery := id()
				const recipient = "missing@example.test"
				token := b64.EncodeToString(random(32))
				start := time.Now()
				fakeForwardHTTP(t, func(r *http.Request) (*http.Response, error) {
					if r.Method != "GET" {
						t.Fatal("mutated mail during lookup")
					}
					if r.URL.Path == "/api/v1/message/test" || r.URL.Path == "/api/v1/message/copy" {
						m := iamMail{To: recipient, Subject: invitationSubject, Body: "token：" + token}
						if strings.HasSuffix(r.URL.Path, "copy") {
							m.Body = "token：" + b64.EncodeToString(random(32))
						}
						if tc == "wrong body recipient" {
							m.To = "other@example.test"
						} else if tc == "wrong subject" {
							m.Subject = "reset"
						}
						return forwardResponse(200, string(encoded(object{"Text": string(encoded(m))}))), nil
					}
					if r.URL.Path != "/api/v1/messages" {
						t.Fatal("unexpected lookup")
					}
					message := object{"To": []object{{"Address": recipient}}, "MessageID": delivery + "@iam", "ID": "test"}
					switch tc {
					case "missing Mailpit ID":
						message["ID"] = ""
					case "no mail":
						message["MessageID"] = "<" + delivery + "@iam>"
					case "wrong envelope recipient":
						message["To"] = []object{{"Address": "someone@example.test"}}
					case "conflicting copies":
						other := maps.Clone(message)
						other["ID"] = "copy"
						return forwardResponse(200, string(encoded(object{"Total": 2, "Messages": []object{message, other}}))), nil
					}
					return forwardResponse(200, string(encoded(object{"Total": 1, "Messages": []object{message}}))), nil
				})
				msg := failureText(func() { k.waitInvitationMail(delivery, recipient) })
				if msg == "" || strings.Contains(msg, recipient) || strings.Contains(msg, token) {
					t.Fatal("missing safe lookup failure")
				}
				if tc == "no mail" && (time.Since(start) != 90*time.Second || !strings.Contains(msg, "emptyDir") || !strings.Contains(msg, "--reissue") || !strings.Contains(msg, "no live link can be exported")) {
					t.Fatal("wrong timeout or missing recovery instructions", msg)
				}
			})
		})
	}
}

func TestKubeInviteMailCopies(t *testing.T) {
	k := fakeKube(t)
	delivery, token := id(), b64.EncodeToString(random(32))
	const recipient = "copies@example.test"
	var deleted []string
	fakeForwardHTTP(t, func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == "DELETE":
			var body struct{ IDs []string }
			check(json.NewDecoder(r.Body).Decode(&body))
			deleted = body.IDs
			return forwardResponse(200, "ok"), nil
		case r.URL.Path == "/api/v1/messages":
			// Offset paging repeats "first" after a newer message arrives.
			var page []object
			for _, name := range map[string][]string{"0": {"first"}, "1": {"first"}, "2": {"second"}}[r.URL.Query().Get("start")] {
				page = append(page, object{"ID": name, "MessageID": delivery + "@iam", "To": []object{{"Address": recipient}}})
			}
			return forwardResponse(200, string(encoded(object{"Total": 3, "Messages": page}))), nil
		default:
			return forwardResponse(200, string(encoded(object{"Text": string(encoded(iamMail{To: recipient, Subject: invitationSubject, Body: "token：" + token}))}))), nil
		}
	})
	messages, got := k.waitInvitationMail(delivery, recipient)
	if got != token || !slices.Equal(messages, []string{"first", "second"}) {
		t.Fatal("redelivered mail must yield one token and every copy", messages)
	}
	if !k.deleteInvitationMail(messages) || !slices.Equal(deleted, messages) {
		t.Fatal("cleanup must remove every copy", deleted)
	}
	deleted = nil
	if k.deleteInvitationMail(nil) || k.deleteInvitationMail([]string{"first", "a/b"}) || deleted != nil {
		t.Fatal("an empty or malformed ID list must not reach Mailpit")
	}
}
