package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

func execute(args []string) error { return executeContext(context.Background(), args) }
func executeContext(ctx context.Context, args []string) (err error) {
	defer func() {
		if v := recover(); v != nil {
			if f, ok := v.(failure); ok {
				err = fmt.Errorf("%s", f.reason)
				return
			}
			panic(v)
		}
	}()
	mode := setting("AIPAY_DEMO_TARGET", "native")
	checkTargetSettings(mode == "k8s", len(args) > 0 && args[0] == "serve-k8s")
	if len(args) > 0 {
		switch args[0] {
		case "serve-k8s":
			serveKubeFixtures(ctx, fixtureDir(args[1:]))
			return nil
		case "fixture-config":
			installFixtureConfig(fixtureDir(args[1:]), os.Stdin)
			return nil
		}
	}
	const usage = "usage: kaivo-demo STATE SERVICEKIT serve|setup [phase] [-o FILE]|run SCENARIO [--rerun TAG] [-o FILE]|smoke [--new] [-o FILE]|invite platform EMAIL ROLE...|invite seller EMAIL\nNative ledger scenarios: ledger-read-only-exit, ledger-carryover, ledger-adjustment, ledger-approvals-inbox"
	var output, tag string
	for len(args) >= 5 {
		option, value := args[len(args)-2], args[len(args)-1]
		if option == "-o" && (args[2] == "setup" || args[2] == "run" || args[2] == "smoke") {
			require(output == "" && value != "", "-o requires one report filename")
			output = value
		} else if option == "--rerun" && args[2] == "run" {
			require(tag == "" && value != "", "--rerun requires one tag")
			tag = value
		} else {
			break
		}
		args = args[:len(args)-2]
	}
	require(len(args) >= 3 && (len(args) <= 4 || args[2] == "invite"), usage)
	root, e := filepath.Abs(args[0])
	check(e)
	repo, e := filepath.Abs(args[1])
	check(e)
	action := args[2]
	if action == "adopt-telegram-bots" && len(args) == 3 {
		env := nativeEnvironment{root, repo, root}
		backend := env.env("backend")
		if backend["AIPAY_ENVIRONMENT"] != "development" || backend["AIPAY_TELEGRAM_API_BASE_URL"] != "http://127.0.0.1:9081" {
			fmt.Println("Skipped mock bot adoption; inspect telegram-bots status with the IAM owner connection for this installation.")
			return nil
		}
		adoptLegacyBots(env.owner)
		return nil
	}
	require(mode == "native" || mode == "k8s", "unknown AIPAY_DEMO_TARGET")
	var invitation invitationRequest
	if action == "invite" {
		if mode == "k8s" {
			args := args[3:]
			reissue := len(args) > 1 && args[1] == "--reissue"
			if reissue {
				args = slices.Concat(args[:1], args[2:])
			}
			invitation = parseInvitation(args)
			dir := filepath.Join(root, "demo-k8s")
			_, err := os.Stat(filepath.Join(dir, "state.json"))
			require(!os.IsNotExist(err), "complete demo setup before inviting a partner")
			check(err)
			require(privateDir(dir), "K8s demo STATE must be a directory owned by you with mode 0700")
			d := driverAt(root, repo, action, dir)
			d.ctx = ctx
			k := newKubeEnvironment(ctx, dir, d.traceForward)
			d.demoEnvironment = k
			d.riskHold() // Check any explicit setting against this setup.
			defer k.closeForwards()
			d.kubeInvite(k, invitation, reissue)
			return nil
		}
		invitation = parseInvitation(args[3:])
		_, err := os.Stat(filepath.Join(root, "stack.env"))
		require(os.IsNotExist(err), "demo invite requires the native process stack")
	}
	target := ""
	if len(args) == 4 {
		target = args[3]
	}
	if action == "smoke" {
		require(len(args) == 3 || target == "--new", "usage: kaivo-demo STATE SERVICEKIT smoke [--new] [-o FILE]")
	}
	base, reference := referenceScenario(target)
	funding := mode == "k8s" && (target == "deposits" || target == "deposit")
	scope := action
	if action == "run" {
		if isMultiBot(target) {
			require(mode == "native", target+" requires the native process stack")
		}
		if target == domainPoolScenario {
			require(mode == "native", "domain-pool requires the native development stack")
		}
		if reference != "" {
			require(mode == "native", target+" requires the native process stack")
			_, err := os.Stat(filepath.Join(root, "stack.env"))
			require(os.IsNotExist(err), target+" requires the native process stack")
			require(reference != epayV2Channel || base != "cancel", "EPay V2 queries a closed unpaid order as pending and declares no inferred close")
		}
		require(scenarios[base] != nil || funding || mode == "k8s" && localCapability(target), "unknown scenario")
		scope = target
	} else if action == "setup" && target == liveOffPhase {
		scope = liveOffPhase
	}
	dir := filepath.Join(root, "demo")
	if mode == "k8s" {
		dir = filepath.Join(root, "demo-k8s")
	}
	check(os.MkdirAll(dir, 0700))
	lockname := "driver.lock"
	if action == "serve" {
		lockname = "fixtures.lock"
	}
	f := roleLock(dir, lockname)
	defer f.Close()
	if action == "serve" {
		require(target == "", "serve takes no target")
		require(mode == "native", "use serve-k8s for Kubernetes fixtures")
		d := driver{demoEnvironment: nativeEnvironment{root, repo, dir}, root: root, dir: dir}
		d.requireGateways()
		d.serve()
		return nil
	}
	if mode == "k8s" && !localCapability(target) {
		// Same rule as the native driver: checkpoints live in a private directory.
		// A tmpfs mount is recommended (see dev/README.md) but not required.
		require(privateDir(dir), "K8s demo STATE must be a directory owned by you with mode 0700")
	}
	d := driverAt(root, repo, scope, dir)
	d.ctx = ctx
	d.output = output
	if tag != "" {
		d.repeat(tag)
	}
	var kube *kubeEnvironment
	if mode == "k8s" {
		kube = newKubeEnvironment(ctx, dir, d.traceForward)
		d.demoEnvironment = kube
		defer kube.closeForwards()
		d.history.Logs = "kubectl logs (in each service's namespace)"
	}
	if action == "setup" || action == "run" {
		d.pinSettings(action, target)
	}
	d.liveEPay = target == livePhase && (action == "run" || action == "setup") || scope == liveOffPhase
	if d.liveEPay {
		d.trimSavedLiveLinks()
		d.liveStep("测试上游运行条件", func() {
			require(mode == "native", "epay-live requires the native stack")
			if scope == liveOffPhase {
				d.requireGateways()
			} else {
				d.checkLivePrerequisites(action)
			}
		})
	}
	startForwards := func() {
		if kube != nil && len(kube.forwards) == 0 {
			kube.startForwards()
		}
	}
	loadOrigins := sync.OnceFunc(func() { d.loadOrigins(kube) })
	start := sync.OnceFunc(func() {
		d.requireGateways()
		startForwards()
		loadOrigins()
		d.syncMerchantKeys()
	})
	switch action {
	case "smoke":
		d.smoke(target == "--new")
	case "invite":
		loadOrigins()
		fmt.Println(d.exportInvitation(invitation, d.invitationMailID))
		return nil
	case "run":
		switch target {
		case disputePaidRelease, disputePaidRefund, disputePaidRace:
			d.history.Checks, d.history.SourceNotes = disputePaidPlan(target)
		case disputeReturn:
			d.history.Checks, d.history.SourceNotes = disputeReturnPlan()
		case "dispute-refund-before-release", "dispute-refund-after-release", disputeReturnPaid:
			d.history.Checks, d.history.SourceNotes = disputeRefundPlan(target == "dispute-refund-after-release")
			if target == disputeReturnPaid {
				d.history.Checks = slices.Insert(d.history.Checks, 1, "Refuse the return on the disputed paid order with HTTP 200, business code 409 and "+rulingOutcomeDenied+". Check zero ruling requests and the unchanged ledger control version.")
			}
		default:
			d.history.Checks, d.history.SourceNotes = round11Plan(target)
		}
		d.report()
		d.stepGroup(target, func() {
			if isLedgerScenario(target) {
				require(d.native(), target+" requires the native development stack")
				_, err := os.Stat(filepath.Join(d.root, "stack.env"))
				require(os.IsNotExist(err), target+" requires the native process stack")
				require(d.env("ledger")["AIPAY_ENVIRONMENT"] == "development", target+" requires AIPAY_ENVIRONMENT=development for ledger")
			}
			if reference != "" {
				require(slices.Contains(d.selectedChannels(), reference), "enable the simulator first with channels-on "+strings.ReplaceAll(reference, "_", "-"))
				require(d.data["step/setup/"+channelStepName(reference, verificationEnableStep)] != nil, "run demo setup channels before "+target)
				if reference == wechatChannel {
					require(d.data["step/setup/"+merchantActivationStep+"/wxpay"] != nil, "run demo setup merchant to approve wxpay access")
				}
			}
			if target == a144NotSent || target == a144NotFound || isA145Scenario(target) || base == kQueryTransient || target == kLedgerCancelEvent || target == disputeReturn || isDisputePaidScenario(target) {
				d.checkA144Environment(target, startForwards)
			}
			if localCapability(target) {
				d.requireNative(target + " (duplicate receipts or native ledger controls)")
			}
			start()
			if funding {
				d.deposits()
				return
			}
			d.run(target)
		})
	case "setup":
		if localCapability(target) {
			d.stepGroup(target, func() { d.requireNative(target) })
		}
		type phase struct {
			name string
			run  func()
		}
		phases := []phase{{"iam", d.identities}, {"registry", d.registration}, {"packages", d.packages}, {"seller", d.seller}, {"channels", d.channels}, {"merchant", d.merchant}}
		if target == livePhase {
			phases = append(phases, phase{livePhase, d.setupLiveEPay})
		} else if target == liveOffPhase {
			phases = append(phases, phase{liveOffPhase, d.disableLiveEPay})
		}
		if funding {
			phases = append(phases, phase{target, d.deposits})
		}
		found := false
		for _, p := range phases {
			if target == "" || target == p.name {
				found = true
				d.stepGroup(p.name, func() {
					if p.name == "packages" {
						loadOrigins()
					} else {
						start()
					}
					if p.name == "merchant" || p.name == "seller" {
						d.selectRoleBots()
					}
					p.run()
				})
			}
		}
		require(found, "unknown setup phase")
	default:
		stop("unknown command")
	}
	if output == "" {
		output = d.reportPath() + ".md"
	}
	fmt.Println(output)
	return nil
}

var rerunTagPattern = regexp.MustCompile(`^[a-z0-9]{1,8}$`)

func repeatable(s string) bool {
	base, _ := referenceScenario(s)
	switch base {
	case "main", "cancel", "refund-before-release", "refund-after-release", "dispute",
		"dispute-refund-before-release", "dispute-refund-after-release", disputePaidRelease, disputePaidRefund,
		"manual-refund", "manual-refund-failure", "late-payment":
		return true
	}
	return false
}

func (d *driver) repeat(tag string) {
	require(rerunTagPattern.MatchString(tag), "--rerun tag must contain 1 to 8 lowercase ASCII letters or digits")
	require(repeatable(d.history.Scenario), "--rerun is unavailable for "+d.history.Scenario)
	if d.output != "" {
		output, err := filepath.Abs(d.output)
		check(err)
		dest, _ := os.Stat(output)
		for _, ext := range []string{".json", ".md"} {
			base, err := filepath.Abs(d.reportPath() + ext)
			check(err)
			existing, _ := os.Stat(base)
			require(output != base && !(existing != nil && dest != nil && os.SameFile(existing, dest)), "-o must preserve the original scenario report")
		}
	}
	d.scope += "/" + tag
	d.rerunTag = tag
	d.history = report{Scenario: d.history.Scenario, RefundFlow: d.history.RefundFlow, Logs: filepath.Join(d.root, "logs"), Started: time.Now().UTC().Format(time.RFC3339)}
	d.loadReport()
}

func localCapability(name string) bool {
	switch name {
	case "duplicates", "ledger-reader", "ledger-matches":
		return true
	}
	return false
}
func roleLock(dir, name string) *os.File {
	f, e := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_RDWR, 0600)
	check(e)
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		stop("another demo process holds this role")
	}
	return f
}

// Record prerequisites that fail before an individual phase step starts.
func (d *driver) stepGroup(name string, run func()) {
	d.active = nil
	defer func() {
		if v := recover(); v != nil {
			if f, ok := v.(failure); ok && (d.active == nil || d.active.Status != "failed" && d.active.Status != "缺样本") {
				d.history.Steps = append(d.history.Steps, &result{Name: name, Status: "failed", Error: f.reason})
				d.report()
			}
			panic(v)
		}
	}()
	run()
}
func main() {
	ctx := context.Background()
	if os.Getenv("AIPAY_DEMO_TARGET") == "k8s" || len(os.Args) > 1 && os.Args[1] == "serve-k8s" ||
		len(os.Args) > 4 && os.Args[3] == "run" && os.Args[4] == disputePaidRace {
		var cancel context.CancelFunc
		ctx, cancel = signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer cancel()
	}
	if e := executeContext(ctx, os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
