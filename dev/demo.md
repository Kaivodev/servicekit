# Phase 2 demo validation

Acceptance is based on the [development plan](../../docs/plan/development-plan.md), the [approval and funds contracts](../../docs/design/contracts.md) and the validation host's `demo/reports`. For commands, see the [native run instructions](README.md#phase-2-demo-driver). The status entries below distinguish driver coverage, completed validation and endpoints that service owners still need to provide.

## Native reference channel scenarios

Run `stack demo run NAME` using a name from the table. The suffix selects the channel, amount, report and resume checkpoints. Each run verifies the persisted payment account before paying. The native simulator accounts are `wechat-demo` (301–310 minor units) and `epay2-demo` (311–320), both at routing priority 0. [Native setup commands](README.md#native-wechat-pay-v3-and-epay-v2-reference-packages)

| Evidence | WeChat Pay v3 | EPay V2 |
| --- | --- | --- |
| Pay at the cashier, verify the callback and merchant notification, and release escrow | `main-wechat-v3` | `main-epay-v2` |
| Acknowledge three copies of one event and verify a single OrderPaid posting and release | `duplicates-wechat-v3` | `duplicates-epay-v2` |
| Request a full manual refund before release, submit seller evidence, obtain two reviews, and verify the refund posting | `refund-before-release-wechat-v3` | `refund-before-release-epay-v2` |
| Check that a failed query preserves the instruction, repeat create, then pay at the original cashier | `k-query-transient-wechat-v3` | `k-query-transient-epay-v2` |
| Close an unpaid order, wait for two independent closed observations and return escrow | `cancel-wechat-v3` | Unsupported. An actively closed unpaid order queries as status 0 (pending), and neither role declares `query.inferred-close@1`. |

WeChat returns a QR instruction. The simulator POSTs a signed AES-GCM notification to `/callback/c/{callback_key}/{order_uuid}` and expects an empty HTTP 204 acknowledgement. Its simulator controls and delivery records use the UUID without hyphens. EPay V2 returns a jump instruction, preserves the UUID on the wire, and sends a signed GET notification acknowledged with HTTP 200 and `success`. Both cashiers accept payment by POST.

The suffixed duplicate scenarios cover callback redelivery. The transient-query scenarios pause the entire simulator listener for 60 seconds. WeChat cancellation asks payment to close the order upstream and checks the successful close and query executions plus reconciliation's separated `closed_unpaid` observations.

Both v4 roles use the public configuration fields declared by their approved manifests. Neither reference family declares an unpaid timeout. Payment permits a first binding to reuse stored configuration and requires an explicit replacement across ABI generations. The driver supplies an explicit v4 configuration with the registered credential reference and digest.

## Gateway packaging and credentials

The driver accepts Rust ABI v3 and v4 packages. Native and Compose require the trade gateway address in `payment.env`. Kubernetes requires the trade and verification addresses in their respective ConfigMaps. Native plaintext transport runs both gateways with service tokens. [Kubernetes configuration and package versions](README.md#kubernetes-gateway-overlay)

`demo setup packages` clones the committed content at HEAD of the sibling upstream-gateway repository. By default it uses pluginctl from that commit to build, package and replay `sim_form_md5`, `sim_form_md5_verify`, `epay_v1` and `epay_v1_verify` individually. The pinned `AIPAY_DEMO_CHANNELS=sim_form_md5` selection limits the original pairs to form-md5. Native `channels-on` opt-ins add their own v4 pairs. The build uses Git, Cargo, Rust 1.99.1 (`wasm32-unknown-unknown`), wasm-tools 1.263.0 and Python 3.14.7. For the build host, see the gateway's build-config.json. The source includes generated bindings. To regenerate them, use wit-bindgen-cli 0.63.0. Alternatively, set `KAIVO_DEMO_PLUGIN_PACKAGES` to a directory containing the selected packages, each with `<code>/manifest.json`, `plugin.wasm` and `fixtures/`. For v3 the driver checks the canonical manifest and computes SHA-256 over the manifest bytes followed by the wasm bytes. V4 uses pluginctl from the recorded source commit to verify the package digest, enabled capabilities and endpoint declarations.

In the plugin manifest, the keys of `secrets` are the field names in the credentials JSON and their values are the secret types. form-md5 uses `trade.json` (`shared`) and `query.json` (`query_key`) in the private handoff directory. The driver writes trade credentials against the preallocated channel ID. Verification credentials still require an independent witness.

Both EPay V1 manifests declare `{"merchant_key":"shared"}`. `prepare` writes the simulator's 32-character merchant KEY for `epay-demo` to the only field in `handoff/epay.json`, `merchant_key`. Under A136 ③, the trade and verification instances each seal the same KEY. The verification witness checks the credentials against the simulator's `shared_secret` and compares their digest with that of the sealed trade credentials. Each approval payload binds its own domain's reference and the same canonical digest. The payment and verification plugin versions must be at least 0.3.0 and 0.2.0, respectively. Both manifests must declare `unpaid_timeout_seconds` as a required string.

## Native stack with form-md5 already provisioned

In the original stack's workspace, use servicekit with this round's changes and sibling upstream-sim source that supports `query_addtime_backdate_seconds`. Keep `demo serve` running and run the commands below from the servicekit root.

```sh
stack() { python3 -B dev/native/stack.py "$@"; }
stack down
stack epay-on
stack build --workspace
stack up
stack demo setup packages
stack demo setup channels
stack demo run main
stack demo run seller-offline
stack demo run cancel
```

`epay-on` supports stopped native gateway stacks with either mTLS or plaintext gRPC. `build --workspace` updates the driver and rebuilds the original stack's simulator from `./cmd/upstream-sim` with a temporary modfile and `GOWORK=off`. Provisioning reuses the md5 checkpoints, obtains two approvals to lower limits for channels still using the old maximum, then completes EPay publication, binding and verification. If `stack coverage status` shows attestation, release and cancellation require a valid attestation. Run `stack coverage file` while the stack is stopped, before `up`.

## Native managed Telegram scenarios

Use the many-bot fixture and backend migration 000008 with IAM migration 000024. For an existing local stack, run the following from the servicekit root. The migration checks key-zero history with the IAM owner connection and adopts it for merchant 10001 and upstream 10002. It stops on a conflicting resolution, or when the history contains update IDs below 10^12, which the mock driver never uses. Set `AIPAY_DEV_TELEGRAM_ADOPTION=off` where an operator decides between seal and adopt; the demo deployment does. The local sealing key in `inputs/backend/telegram.key` belongs with the database backup.

```sh
python3 -B dev/native/stack.py down
python3 -B dev/native/stack.py build --workspace
python3 -B dev/native/stack.py demo-config
python3 -B dev/native/stack.py migrate
```

Start the rebuilt fixture in a separate terminal with `python3 -B dev/native/stack.py demo serve`. Then run `python3 -B dev/native/stack.py up`. On a fresh stack, complete `python3 -B dev/native/stack.py demo setup`. On a provisioned stack, run `python3 -B dev/native/stack.py demo setup registry` to register both existing approver devices with backend. The notice drill needs the provisioned form-md5 simulator channel, merchant V2 app, funded seller and release worker.

```sh
(
  set -e
  for scenario in multi-bot-import multi-bot-add multi-bot-isolation multi-bot-session \
                  multi-bot-notices multi-bot-group multi-bot-disable multi-bot-rotate
  do
    python3 -B dev/native/stack.py demo run "$scenario"
  done
)
```

| Scenario | Checks |
| --- | --- |
| `multi-bot-import` | Imports both env identities first with two approvals. Restarts backend once with managed mode off and verifies both registered and legacy routes close. Restarts with the prepared settings and checks delivery through the registered routes. |
| `multi-bot-add` | Approves a new bot, checks its live webhook and impact without a backend restart, then scans HTTP responses, approval records, audit, runtime logs, reports and private driver evidence for the submitted token. Only the fixture registry stores the token. |
| `multi-bot-isolation` | Replays the same update twice per merchant bot, checks one reply each, and rejects crossed secrets and cross-role registration. |
| `multi-bot-session` | Uses a new test user on two bots, checks the same account, rejects replay of a just-consumed TOTP and verifies role-wide unbinding. |
| `multi-bot-notices` | Pays four simulator orders. For 403, 401 and 429 it checks a single private receipt on the backup. After a timeout it observes a retry on the first bot, disables it and checks the pending delivery switches. |
| `multi-bot-group` | Checks addressed commands, silent non-owners, rebinding, and a departure reported by another bot. Restores the group to the imported merchant bot and waits for challenge deletion. |
| `multi-bot-disable` | Disables the extra bot, queues a fixture update, checks last-active refusal and two-vote disable, then restores both bots and verifies that re-enabling discarded the backlog. |
| `multi-bot-rotate` | Changes the token, verifies erasure of the previous ciphertext, delivers using both webhook secrets and checks that a URL mismatch pauses intake until operator recovery. |

Rerun a failed command to resume its checkpoints. A completed scenario gets a fresh run ID on the next invocation. Each scenario that creates a bot disables and retires it before removing its fixture credentials. The two imported identities stay active. A role needs a free slot below the ten-bot limit. For the last-active drill, one role must have its imported bot as its only other active bot. Repeated runs also share the backend limit of 20 submissions per operator per hour. IAM counts successful MFA attempts and consumes each TOTP step, so allow time for the driver to pace them.

Reports are under `../.local/dev/native/demo/reports/`. The ten-minute uncertain-delivery deadline and one-hour previous-secret expiry belong to backend integration tests. The native supervisor restarts only backend. For a stack with an external supervisor, import pauses after both approvals. Restart that backend with `AIPAY_TELEGRAM_MANAGED=false` and rerun the same command to verify both roles closed. At the next checkpoint, restart with `AIPAY_TELEGRAM_MANAGED=true` and rerun to verify both managed routes and the closed env routes. Keeper restart verification belongs to the deployment that runs the keeper.

## Native domain pool validation

Use `prepare --domain-pool` on a separate native stack, or `demo-config --domain-pool` on an existing stopped stack. Backend must include migration 000007 from `wip/a154-backend` and IAM must include 000023. Complete regular setup after migration. If setup is already complete, run `demo setup registry`. Keep the simulator, `demo serve`, both gateways and provisioned V1 and V2 merchant applications available. Run `python3 -B dev/native/stack.py demo run domain-pool`.

The driver first reads the latest probes for all four hosts. DNS and TLS must be marked as passing in the test, and a real HTTPS probe must pass on the local public listener. The cashier must have an actual SPA check result. The report records its boolean value. The current backend public listener does not serve the partner's static `/c` page, so the SPA check may show a failure. Before enabling a host, backend checks DNS, TLS and HTTPS results from the last ten minutes.

| Step | Acceptance criteria |
| --- | --- |
| 1. Initial hosts | The default layer points to `api` and `pay`. Submit a 2.00 CNY EPay order through the primary API, pay at the simulator and verify the notification, signed return, independent release and balances. |
| 2. Enable `api2` with two approvals | Operations submits the request. Two registered approvers sign the same `request_digest` in order. After the first vote, creating an order on `api2` still returns HTTP 421. Within five seconds of execution after the second vote, the same request on `api2` returns 303 with a `pay` link. |
| 3. Drain `pay` with one operator | Enable `pay2` with two approvals and add it to the default cashier allocation. After one operator drains `pay`, new links point to `pay2`. Links issued on `pay` before the drain still allow payment and a signed return. |
| 4. Disable `pay` with one operator | The original link's API returns HTTP 200 with business code 410. Resubmitting the same merchant order number and parameters returns a fresh `pay2` token with the same platform order ID and trade number. |
| 5. Last cashier | A single operator's attempt to disable `pay2` must return HTTP 409 with the string error code `INGRESS_DOMAIN_LAST_ACTIVE`. |
| 6. Application-specific API | With two approvals, mark `api2` as exclusive, then assign it to the V1 application. The application creates an order with a usage record. A signed request from another V2 application gets 421 there. Both the effective allocation and the merchant bot's `/app` point to `api2`. |
| 7. Disable the exclusive API | After one operator disables `api2`, the effective allocation reports `source=fallback` and `layer=default`. The application can create an order on `api`, and `/app` shows that default address. |
| 8. Host isolation | Creating an order on a host outside the pool returns HTTP 421. Calling the cashier API on an API host returns HTTP 404. |

On success, the driver restores the default weights for `api` and `pay`, clears the demo application's override and the exclusive flag on `api2`, and leaves both alternate domains disabled. Backend keeps the approval history and increasing versions. A new run uses new order numbers and command keys. An interrupted run resumes from its checkpoints. The table omits the common host suffix `.aipay.test`.

## Channels and amounts

| Mode and channel | Simulator account | Range (minor units) | Scenarios and amount per order |
|---|---|---:|---|
| Gateway `epay_v1` | `epay-demo`, PID 1001 | 101–10000000 | main, duplicates, dispute, seller-offline, bot-notices, statement, archived-work, cancel. Each order is 2.00 CNY. |
| Gateway `epay_v1` test upstream (explicit setup) | Operator-supplied test merchant | 111 | epay-live, 1.11 CNY, priority 0 |
| Gateway `sim_form_md5` | `md5-demo` | 1–100 | refund-insufficient, refund-before-release, refund-after-release, dispute-refund-before-release, dispute-refund-after-release, manual-refund, manual-refund-failure, late-payment. Each order is 1.00 CNY. |
| Native gateway `wechat_v3` | `wechat-demo` | 301–310 | WeChat reference scenarios, 3.01 CNY per order, wxpay, priority 0 |
| Native gateway `epay_v2` | `epay2-demo`, PID 1002 | 311–320 | EPay V2 reference scenarios, 3.11 CNY per order, alipay, priority 0 |
| Native gateway `epay_v1` | `epay-demo` | 101–10000000 | dispute-return, 2.00 per order |
| Gateway `sim_form_md5` | `md5-demo` | 1–100 | dispute-return-paid, 1.00 per order |

Payment filters the seller’s eligible channels by payment method and amount, then applies routing priority. Channel pricing, risk controls and verification accounts each require two approvals per channel. Default platform pricing for the merchant is provisioned once. The report reads the original channel and amount from `payment_orders`, then configures the individual test order at its actual account. Payment supplies the notification URL from `AIPAY_PLUGIN_CALLBACK_URL`. The default template uses `/callback/{channel_code}`. WeChat opt-in enables the account-key template described above. Both EPay families send GET notifications. WeChat and form-md5 send POST notifications. Refund checkout and payment queries use the original order's channel. After the seller submits manual refund evidence, two platform reviewers sign the current version with WebAuthn. The development objection window is 10 seconds. After review, reconciliation issues TradeRefundAuthorized and ledger posts it.

The EPay V1 trade and verification accounts use the same T. The driver reads `AIPAY_PLUGIN_INSTRUCTION_TTL` from payment.env or the Kubernetes payment-config, and rounds up to whole seconds. V3 stores the TTL plus one hour. V4 stores the one-hour margin after the deadline. A ten-minute TTL gives T=4200 seconds for both. Before the merchant closes the two EPay cancel orders, the driver sets `query_addtime_backdate_seconds=T+120` (default 4320) on each order's simulator scenario. This backdates only `addtime` in the query response. The plugin returns `closed` after the unpaid timeout. The upstream cashier page still accepts payment.

## EPay test upstream integration

Complete regular gateway stack setup and enable payment acceptance for the merchant V1 application. The operator supplies a regular file with mode `0600` and one `KEY=VALUE` per line for `EPAY_TEST_BASE_URL` (HTTPS root URL), `EPAY_TEST_PID` (positive integer without leading zeros) and `EPAY_TEST_KEY` (no whitespace or control characters). In the package release approval material, `domains` must list the hostname for both `epay_v1` and `epay_v1_verify`.

```sh
export KAIVO_DEMO_EPAY_LIVE_FILE=/path/to/private/epay-test.env
python3 -B dev/native/stack.py demo setup epay-live
python3 -B dev/native/stack.py demo run epay-live
```

Setup without arguments provisions only regular channels. Explicit setup adds `EPay 测试上游` (EPay test upstream) for the same seller and reuses both published plugins. Under A136 ③, the trade side seals the KEY through payment's `StoreChannelCredentials`. The verification side witnesses the same canonical digest using `operator-file/EPAY_TEST_KEY`, then seals the KEY independently. On resume, the driver rereads the file. All three values must match the initial setup. The report shows only the hostname for the gateway address and marks the PID as `<configured>`.

The two simulator channels have priority 1. The test upstream accepts only 111 minor units and has priority 0, so payment selects it first. The integration creates an order through merchant V1 at `/mapi.php` because backend's V2 response signing rejects raw `&` in field values. This has been reported separately as a backend issue.

After a successful V1 create, the driver takes `payurl`, falling back to `qrcode`. It checks the bound channel account and prints the validated upstream link for the payer. If the backend returns a buyer cashier link, the driver reads the original upstream instruction from the payment order, as it does on resume. Links containing the operator KEY, including after URL decoding, are rejected. Reports and checkpoints retain the upstream origin and path, or `<origin>/c#<redacted>` for a buyer cashier link.

Callbacks from the real upstream cannot reach the native stack. Payment polls unpaid orders at intervals of up to 10 minutes, so confirmation can take about 10 minutes after payment. The driver checks the payment time in the ledger every 15 seconds. `AIPAY_DEMO_EPAY_LIVE_CLIENT_IP` defaults to `127.0.0.1` and can be set to a valid IP. `AIPAY_DEMO_EPAY_LIVE_WAIT` defaults to `30m`. On timeout, the report shows `unpaid`. Rerun the same command to keep waiting for the original order.

After release and collection of gateway evidence, the risk account reads the test channel's current version and stops new assignments through the platform's `emergency-disable`. If payment fails or the run is abandoned, run `python3 -B dev/native/stack.py demo setup epay-live-off` to disable the channel separately. The command skips an already disabled channel. Disabling the channel neither closes orders nor issues refunds. Credentials stay in the native trade and verification gateway databases until the native stack is deleted.

## Setup checklist

| Operation | Entry point and success criteria | Current status |
|---|---|---|
| Initial administrators | The IAM owner uses `bootstrap` to seal the same declaration. Each administrator sets a password through secure email and the platform's `auth/password/reset`, logs in, registers an ES256 credential, logs in again and completes the challenge. | Pending validation host run |
| Staff invitations | Administrator 1 uses the platform's `invitations/platform-staff` to invite two approvers, one reviewer, one operations staff member and one risk officer. Administrator 2 approves protected invitations. Each person accepts using their own email token, registers WebAuthn and signs in. | Pending validation host run |
| Approver registration | Run payment `approvers register` and reconciliation `registry approvers/dispute-approvers register`. Dispute registration uses the key ID returned by payment and the same individual. On retry, list existing registrations first and check the fingerprint. | Pending validation host run |
| Packaging | Build the four Rust ABI v3 packages and verify each digest before upload. | Pending validation |
| Seller | Register in a private Telegram chat with `/start` and get the account ID with `/balance`. Use the account ID and Telegram user ID to verify `iam_telegram_bindings.user_id` in a read-only query. Persist the six declarations and run the IAM owner's `sellers activate`. An administrator invites the same account and email. The seller accepts, binds TOTP and signs in. For an existing registered account, verify it with `sellers list`. | Pending validation host run |
| Wallet and deposits | `deposits-on` generates bindings for the actual seller. Ledger's `wallets register` opens collection_wallet. Check the seller portal and wallet after each sample, including normal, replay and the block-three sample with a delayed original receipt. | Pending validation host run |
| Publication in both domains | Operations uploads to the platform's `plugins` and `verification/plugins` separately. Two registered approvers each sign the canonical material generated by the owner. Check the actual submitter's `requested_by`, the material digest, both signature records and the final status. | Pending validation host run |
| Channel | Operations requests a payment method, seller channel, pricing for both sides and plugin enablement. The risk officer submits a policy with a 20-second hold through `risk-policies/requests`. Two approvers sign each request separately. After pricing and the risk policy take effect, enable the channel with two approvals. | Pending validation host run |
| Independent verification | Check the independent form-md5 query key or the EPay shared-key exception. After the owner witnesses it through `registry attestations register`, operations seals the credentials at `verification/credentials` and requests two approvals for `verification/accounts` and `verification/enables`. | Pending validation host run |
| Merchant | In private chat, run /start and /totp, use GET/POST on the browser binding page, then run /balance, /business_create and /app_create. Configure a loopback CIDR for V1. Use /key_generate for first delivery and check deleteMessage for the same message ID. Create a separate V2 application and upload the merchant public key for order closing and refunds. | Pending validation host run |
| Payment acceptance | Run /access_apply, follow each prompt with /access_next, then run /access_submit. The reviewer reads the revision and material hash on the platform before submitting reviews. The merchant runs /access_enable with the version returned by /access. | Pending validation host run |

## Buyer cashier

Run `python3 -B dev/native/stack.py demo run cashier-submit` after setup with a cashier-enabled backend. The scenario uses the same EPay simulator account as `main`. It signs a V1 GET to `/submit.php` and a V2 form POST to `/api/pay/submit`. Each creates a separate 2.00 order and must return HTTP 303 to the prepared buyer cashier origin.

The driver polls the backend public listener for up to 60 seconds, then pays at the simulator link obtained from `/go` or the desktop QR instruction. It checks that the unpaid view withholds a ready return, an invalid token gets envelope code 400, and a cross-origin action redirects to the tokenless cashier page. After payment it checks the merchant notification and the signed `/return` query against the order. V1 uses the merchant MD5 key and V2 uses the platform RSA public key. Each order must reach `RELEASED` with the expected balance changes before the scenario completes.

## Funds scenario checklist

Both K scenarios require the native stack with trade and verification gateways, payment at schema version 24 or later, and the simulator test control token. Set `AIPAY_ENVIRONMENT=development` on payment for `k-ledger-cancel-event` so its owner can run `dev archive-work`.

This table uses the UG-7 configuration for validation. For runs before the switch, see the [historical validation records](README.md#validation-records).

Before recording `余额基线` (balance baseline) for each escrow sample, the driver waits for in-flight holds on both the seller and merchant to reach zero. Any risk hold from the previous scenario first reaches its normal release. If holds are still outstanding after 2 minutes, the driver stops and lists nonzero balances, the count awaiting release and the seller's orders with holds in the report.

| Scenario | Operations and acceptance criteria | Current status |
|---|---|---|
| cashier-submit | V1 and V2 buyer cashier submits, signed returns and escrow release via the EPay simulator. | Pending native run |
| epay-live | Pay 1.11 CNY in the browser. Check gateway create and query records, the independent paid observation, release authorization and balances. Then disable the test channel. | Pending validation host run |
| main | Create a V1 order at /mapi.php. After the seller portal shows a hold of Q, open the simulated cashier page and pay via HTTPS POST. The simulator calls back to backend. Payment's active query produces OrderPaid. The merchant verifies the signature and returns success. When the risk hold expires, reconciliation independently queries the order and signs the authorization. Ledger releases the funds. The seller loses Q, the merchant gains N, and the three fees increase by F in total, with Q=N+F. | Passed on EPay on the native mTLS stack on 2026-11-26 |
| cancel | Use V2 /api/pay/create and /api/pay/close on two separate orders. The first requires two closed/unpaid observations at least five seconds apart before returning Q. For EPay, check payment's `关单审计` (order close audit) for the skipped close, the timeout-based completion code and `取消核验请求` (cancellation verification request). Pay at the cashier after the first observation. Require a later paid observation and no `取消授权` (cancellation authorization). Payment may detect payment before the independent recheck and switch to release verification, so a paid observation under either cancellation or release verification counts. Wait for release and check seller −Q, merchant +N and three fees totaling +F against that order's baseline. | Passed on EPay on the native mTLS stack on 2026-11-26 (the late-payment step resumed after an assertion fix, using the original sample's evidence) |
| a144-not-sent | Pause the native EPay listener for 3 seconds. Use the dispatch grant audit ID to verify transport_connect on the first create, zero requests sent and a successful retry. Get the payment instruction from the original platform order, verify the merchant notification signature and check release balances. | Pending native run |
| a144-not-found | The native simulator loses one transmitted create. The original escrow stays RESERVED while queries report the missing order. After the development owner backdates the create, check the system close reason, the cancellation request's protobuf basis, two not_found_unpaid observations at least 5 seconds apart and the cancellation authorization. Finally, check the original order, hold and balances. | Pending native run |
| a145-never-sent | Pause the native simulator for 60 seconds. Force-close an unsent EPay order in retry_create, count eligibility retries, and check zero transmitted creates, two not_found_unpaid observations, and the returned escrow. | Pending native run |
| a145-stale-binding | Temporarily rebind the EPay trade account to epay_v1 0.3.1. Check payment's rejected query, independent verification by epay_v1_verify ≥ 0.3.0, cancellation, and unarchived order work. Restore the newest published trade version with two approvals, including on failure. | Pending native run |
| a145-unpaid-before-t | Lose one create and shift the instruction TTL. Verify that both signatures precede the unpaid timeout, then trace the two not_found_unpaid observations to cancellation and the seller balance. | Pending native run |
| a145-late-payment | Force-close a bound order using two closed_unpaid observations, then pay at its cashier. Match the late-payment row, platform view and audit to the approval. Close the seller evidence review and check that escrow is unchanged. | Pending native run |
| a145-refusals | Check early submission, self-approval with the risk credential, approval after payment, and submission on the paid order. Verify the normal merchant notification and release with zero cancellation requests. | Pending native run |
| k-query-transient | Create a 2.00 EPay order and pause the listener for 60 seconds. Check the query failure kind, AWAITING_PAYMENT and PENDING states, and the retained instruction. Repeat the create during the pause and verify both links resolve to the same simulator instruction. After recovery, pay through that link and verify the merchant receipt and RELEASED balances. | Pending native run |
| k-ledger-cancel-event | Close an unpaid 2.00 EPay order. Once payment requests verification, archive its work and check that reconciliation has issued no cancellation authorization yet. Verify one `order.ledger_cancelled`, zero `order.ledger_verified`, one `order.dev_work_archived`, unfinished archived work, and the returned escrow. | Pending native run |
| dispute-return | On the native simulator gateways with payment migration 000025 and `AIPAY_ENVIRONMENT=development`, dispute an unpaid EPay V2 order and archive its work before authorization. Refuse release with business code 409 and `DISPUTE_RULING_OUTCOME_NOT_ALLOWED` over HTTP 200, zero ruling requests and an unchanged ledger version. Backdate the order and obtain two approvals for return. Match the ruling and two window-separated closed-unpaid observations to one cancellation authorization. Check CANCELLED, seller +Q, unchanged merchant and fee balances, one `order.ledger_cancelled` with both IDs, zero `order.ledger_verified`, and resolved platform and seller views. Verify V2 query status 0, a refused merchant close (code -1) that leaves the order cancelled, and zero notifications. | Pending native run |
| dispute-return-paid | With payment migration 000025, pay a form-md5 order and register a pre-release dispute. Refuse return to the seller with HTTP 200, business code 409 and `DISPUTE_RULING_OUTCOME_NOT_ALLOWED`. Check zero ruling requests, the same ledger version and DISPUTED. Approve the refund with two signatures, review seller evidence with two reviewers and wait out the objection window. Match the independent refund authorization to the single REFUNDED posting and check seller +Q with unchanged merchant and fee balances. | Pending native run |
| ledger-adjustment | Verify a two-approver seller credit, its evidence download, a linked reversal and rollback on insufficient balance. Compare the paged history with the executed requests. | Pending native run |
| ledger-approvals-inbox | Verify access, pending pagination and the four typed ledger approvals during a read-only episode. Restore normal mode and check that executed requests leave the inbox. | Pending native run |
| refund-insufficient | After release, the merchant must independently spend funds until its available balance is below N. Verify the signature on the V2 rejection. Check payment's reservation denial audit and stopped/RESERVING state, zero refund reservations, zero seller evidence submissions and zero `上游退款调用` (upstream refund calls). The ledger stays RELEASED with the same posting sequence. | Pending validation host run |
| settle-refunds | Scan the demo seller's existing manual refunds. Resume evidence submission and two-person approval. Check reconciliation authorization, ledger settlement and the seller's balance. This can finish orders from older scenarios without their original simulator records. | Pending validation host run |
| refund-before-release | A merchant V2 full refund returns a signed acceptance receipt and refund number. The seller submits evidence and the platform obtains two signatures. Wait for the objection window to close and for independent authorization. Check the PRE_RELEASE reservation of Q, REFUNDED, the original balances and the final V2 refund query. | Pending validation host run |
| refund-after-release | Verify release against the locked quote, then request a manual refund through merchant V2. Check the POST_RELEASE reservation of N. After independent authorization, the seller, merchant and three fee balances must return to their pre-order values. Check the refund number and original amount in the merchant's final status query. | Pending validation host run |
| manual-refund | After release, operations reauthenticates with WebAuthn and initiates a full refund. The seller submits v1 evidence using TOTP. A platform reviewer rejects it and the seller submits v2. Check that both the platform review read and approval endpoints return 404 on the seller listener. Two people sign v2. After the objection window, verify independent settlement, merchant −N, each of the three fee reversals and seller +Q. Check the seller's work item and the merchant's success notification event. | Pending validation host run |
| manual-refund-failure | Operations initiates a refund before release, reserving the original escrow Q. The risk officer requests a failure determination and two other people approve. Use RefundFailed v2, the manual review record and the authorization to verify that ledger restores RESERVED and the payment order returns to RISK_HELD. Then check the authorization, posting and balances for normal release. | Pending validation host run |
| late-payment | Set late_payment on the original form-md5 order. Wait for ledger to return escrow and the payment order to reach CANCELLED, then pay through the original cashier link. The late-payment record's digest must match the active query. After the seller submits evidence and two people approve, the case becomes CLOSED immediately. The order stays CANCELLED. The ledger version, postings, balances and cancellation authorization stay consistent. | Pending validation host run |
| dispute | Operations registers the original order and the merchant's /order evidence. The seller adds evidence for that order through their own portal. The risk officer submits a ruling to release funds to the original recipient. Two approvers sign. Wait for reconciliation review and ledger posting. | Passed on EPay on the native mTLS stack on 2026-11-26 |
| dispute-refund-before-release | Register a dispute after payment and before release. Both parties submit evidence and two approvers approve the refund. A118 atomically transfers DISPUTED escrow to a PRE_RELEASE reservation of Q. After two signatures on the seller's evidence and the end of the objection window, reconciliation independently authorizes the refund and ledger settles it exactly once. The seller recovers Q and merchant and fee balances stay the same. | Pending validation host run |
| dispute-refund-after-release | Register a dispute through the platform after release. Check that N moves from the original recipient's available balance to user_risk_held under the dispute ID. After both parties submit evidence and two approvers approve the refund, A119 converts the hold to a POST_RELEASE reservation of N. The seller submits refund evidence and the platform obtains two signatures before reconciliation independently authorizes settlement. Settlement reverses the three fees totaling F, returns Q to the seller and clears both the original hold and the refund reservation. | Pending validation host run |
| duplicates | Send three identical callbacks for the original order. Wait for release and check for a single balance change. Have two real ledger pullers read the same signed collection envelope. Check the digest of the full bytes, the cursor conflict and a single posting. For a separate order, pause ledger's matches pull. After the real authorization is issued, operations registers a dispute, then pulling resumes. The stale authorization must be quarantined. The risk officer submits a ruling against the current version and two approvers sign it. Only the new authorization can post. | Three EPay callbacks and release passed on 2026-11-26. The two-puller step hit the PostgreSQL connection limit and still needs a rerun. |
| seller-offline | The seller reauthenticates with TOTP and toggles this order's channel. The seller online-state version increases by one on each side and the platform control_version stays the same. A new order gets a signed rejection while the channel is offline. The original paid order still releases. A new order succeeds after the channel goes online. | Passed on EPay on the native mTLS stack on 2026-11-26 |
| bot-notices | Trigger `已收款` (payment received) and `资金已可用` (funds available) with a new order. Match backend's sent deliveries by event ID and sequence. Use both order numbers and the fiat/USDT amounts to verify the four private and group message IDs. Check delivery of the setup review result. | Passed on EPay on the native mTLS stack on 2026-11-26 |
| statement | List business dates in private chat and receive a zip. Check its description, published public key, manifest signature, the three file digests and CSV/JSON against that day's journal entries. Both commands in the bound group direct users to private chat. | Outside UG-7 validation. Ledger publishes files by UTC+8 calendar day, so a new stack cannot publish on its first day. Independent of the upstream channel. Passed on form-md5 on 2026-11-24. |
| archived-work | Set `api_fault=malformed` on the EPay order to keep returning an unknown query result. Send `PUT` with `{}` to restore normal responses. Platform operations selects the original task from the archive and restores it after WebAuthn reauthentication. Check the operator, version, original attempt count, reason and worker reclaim record. | Outside UG-7 validation. The wait comes from payment retry backoff (about 2.5 hours) and is independent of the upstream channel. Source review confirmed that a truncated EPay response is classified as unknown. Passed on form-md5 on 2026-11-24. |

## Round 11 run requirements

- The driver automatically queues `/start` according to IAM's per-user registration rate limit. Consecutive scenarios may need to wait several minutes.
- After upgrading as described in the README, restart the updated `demo serve`. Statement attachments are stored by SHA-256 in the private `demo/documents/` directory so the original received bytes can be unzipped. `messages.json` and the report record the filename, size, digest and description.
- Before checkout, `seller-offline` obtains a TOTP assertion bound to the offline command. It then checks the order of events using `seller_online_changed_at` on both sides, ledger's payment time and the release posting. An interrupted scenario may leave the original channel offline. Resume the same scenario to reuse the original command, order and version.
- Standalone runs of `bot-notices` and `statement` both check the actual group binding in IAM. If no group is bound, send `/bind_group` in the group first. The merchant then confirms in private chat.
- `archived-work` invites a platform SRE. The first failed EPay query time comes from `首次查单失败[0].occurred_at` (first failed order query timestamp) in the report. Scheduled pending queries can be up to 10 minutes apart before failure backoff begins. Payment defaults to 11 attempts. The ten backoff intervals total about 2 hours 25 minutes. The driver waits up to 3 hours by default. Use `AIPAY_DEMO_ARCHIVE_WAIT=0s python3 -B dev/native/stack.py demo run archived-work` to create a sample and check immediately. If the order is not yet archived, the report ends with `缺样本` (missing sample) and lists the attempt count and next eligible claim time. Keep the worker, simulated upstream and mock Bot API running and rerun later. When paging through results, the driver restores only this scenario's order task.
- `statement` prefers the most recent published merchant file. If there are no merchant entries eligible for settlement, complete a new escrow payment first. Ledger publishes that day's entries after midnight UTC+8. The task checks every 2 seconds. Files are not automatically backfilled for dates that closed successfully under an older version without producing a file. You can interrupt the wait and rerun. In the report, `matched_journal_lines` counts all matching journal lines for the statement day.

## Reports and evidence

- The report records actual steps, entry points, HTTP status, backend business codes or protocol errors, request correlation IDs, balances and evidence at each step. On error, check `logs/<service>/process.log` and `logs/<service>/runtime.log` in the state directory. Authentication material and simulator cashier tokens go only into private state.
- The merchant collects evidence through the bot's /balance, /orders and /order. The seller uses `accounts/{seller_account_id}/balance`, `holds?order_id=…` and order details. The platform order snapshot supplies the original recipient account and locked quote Q/N/F. Merchant-initiated refund scenarios use a signed V2 refund query.
- When a service has no external read model for the required evidence, read it in an explicit PostgreSQL READ ONLY transaction. payment_outbox supplies the event type, ID and sequence. reconciliation_verification_evidence, reconciliation_authorizations and reconciliation_outbox supply the independent query, issuance time and sequence. ledger_trade_authorizations, ledger_trade_refunds and ledger_trade_reservations supply the execution version, reservations and release postings. ledger_balances totals the three original platform fees. For deposits, also query ledger_inbox, ledger_trade_deposits and ledger_trade_unmatched_receipts. The sealed IAM digest is used only to resume the same provisioning ceremony.
- For manual refunds, start with the seller evidence version, platform approval ID and request digest. The report checks the authorized record in `reconciliation_manual_refund_resolutions`, the authorization ID and the ledger settlement posting. Dispute scenarios also check ruling approval and refund success events, verify that the single settlement came from the signed authorization, then use the reservation sequence to verify that both the original hold and the refund reservation cleared.
- For an existing native stack, stop it, run `python3 -B dev/native/stack.py demo-config`, build the workspace containing manual refunds and run migrations. For the same scenarios in staging, also set payment's objection window and reconciliation's minimum to 10 seconds and enable refund notifications. The older automatic refund scenarios and this round's manual scenarios use separate order and approval checkpoints and share the same account setup. If any manual refunds remain open, run `stack demo run settle-refunds` before recording a new `余额基线`. Run balance scenarios serially so other orders do not change the baseline.
- Each dispute refund report includes server source locations and the criteria that may affect execution. If post-release registration returns 404, 405 or 501, the scenario ends at the platform endpoint with a "missing endpoint" error. A 404 can also mean the owner could not find the original order. A 409 can indicate a control version conflict. Use the order status, version and request ID in the report to diagnose it.
- See the [validation record](README.md#2026-11-20-phase-2-demo-validation) for the original scenarios run on 2026-11-20. Both dispute refund scenarios passed on 2026-11-22. See the [validation record](README.md#2026-11-24-round-11-demo-validation) for the round 11 results from 2026-11-24.

## Seller deposit validation

After `prepare`, run `refresh-market` first, then use `demo setup seller` to generate the dataset and open collection_wallet. The genesis block uses the generation time. Each subsequent block advances by 3 seconds by default. Receipt confirmation uses the time of the corresponding block and keeps that value when restarting or reusing an existing dataset.

Before publishing normal or unfinalized, the driver checks the USDT/USD rate in a read-only ledger transaction. On success, it records the version, observation time and rate in the report. When publishing manually, pass the corresponding receipt's `confirmed_at` from `deposits/scenario.json` to the psql variable of the same name. The following query must return one row.

```sql
SELECT version, observed_at, rate FROM ledger_usd_rates
WHERE asset = 'USDT' AND observed_at <= :'confirmed_at'::timestamptz
ORDER BY observed_at DESC, created_at DESC, version DESC LIMIT 1;
```

If the query returns no rows, first check that ledger loaded `AIPAY_LEDGER_DEV_USD_RATES_FILE`. If an older dataset's receipt predates the first observation, a rate from a later minute cannot cover it. A quarantined on-chain transfer will not post even on replay. To repeat full demo validation, preserve the original stack for evidence. Use a new isolated stack, refresh rates first, then generate the dataset and publish new transfers.

**Balance snapshots.** Use the ledger owner's read-only connection and pass the wallet code above and the seller UUID as the psql variables `wallet` and `seller`. Run the query before publication, after the original receipt, after verification and after replay. Keep all three results for each snapshot. The wallet's registered value must be true. Also record the collection head, both consumers' inbox states and the posting sequence number.

```sql
WITH wanted(code) AS (VALUES
    (:'wallet'), ('unmatched_receipts:USDT:BSC'), ('user_available:USDT:' || :'seller'))
SELECT w.code, a.id IS NOT NULL AS registered,
       COALESCE(b.balance_units, 0) AS units, b.last_seq
FROM wanted w
LEFT JOIN ledger_accounts a ON a.code = w.code
LEFT JOIN ledger_balances b ON b.account_id = a.id
ORDER BY w.code;
```

| Operation in sequence | Verification and balance checkpoints (units of 10⁻⁶ USDT) |
|---|---|
| `receipt add normal`, then add again | Both calls return the same event ID. The wallet and suspense balances each increase by 1,000,000,000. To observe both steps, start with `--finalized 0`, record the snapshot, stop the stack, set the height to 2 and restart. After reconciliation verifies the receipt, suspense returns to baseline, the seller gains the same amount and the wallet retains its first increase. |
| `receipt replay normal` | The event has a new ID and the next sequence, with the original receipt_id, payload and on-chain tuple. Ledger reuses the original posting. Reconciliation quarantines the second claim on the same receipt. All three balances match the post-verification snapshot. |
| `receipt add mismatch` | The receipt reports 2,234,567 units and the independent chain log reports 1,234,567 units. Both also have an on-chain remainder below 1 unit. Reconciliation quarantines the transfer. The seller's available balance does not increase. Ledger still increases the wallet and suspense balances when it receives the signed receipt. Compare each posting against the baseline. |
| `receipt add unfinalized` | Block 3 exists. With the default finalized=2, reconciliation stays pending and retries. Raising the height to 3 allows verification. This sample has raw=1,000,000,000,001, equivalent to 1 unit. |

**`核实事件先到` (verification event arrives first).** Before publishing an unused sample, stop the stack. For example, reserve the unfinalized sample from the table. Temporarily point AIPAY_LEDGER_COLLECTION_ADDR in `env/ledger.env` to an unused local port and keep reconciliation's real collection address. Start the stack, publish the sample and wait for the chain's finalized height to reach the sample height. Use a read-only ledger connection to inspect ledger_inbox. Confirm that SellerDepositVerified from reconciliation.matches has arrived and is pending and that all three balances still match this sample's baseline. Stop the stack, restore ledger's collection address, restart and wait for the original receipt. Check that ledger_trade_unmatched_receipts.posting_seq and ledger_trade_deposits.unmatched_seq refer to the same wallet posting, suspense returns to baseline and the seller and wallet each increase only once. Submit only collection receipts during this validation. Reconciliation issues the verification event.

## Contract stream wiring

| Contract stream | Stack wiring and validation scope |
|---|---|
| iam.applications | Payment pulls over mTLS, verifies signatures against the IAM event JWKS and checks freshness. |
| collection.deposits | The development producer on 9106 signs receipts. Ledger and reconciliation pull them. Reconciliation also checks the original transfer through an independent EVM RPC. |
| payment.orders, payment.pricing | Both ledger and reconciliation configure the payment address, signing public key and pull switches. |
| reconciliation.matches | Ledger enables pulling this stream alongside collection.deposits. The late receipt, concurrent delivery and stale authorization samples each check the two stream cursors and the posting results. |
| ledger.trades, ledger.journal, ledger.checkpoints | Ledger exposes funds events, journal entries and signed checkpoints for reading. The demo verifies these through authorized account and hold queries and the owner's journal evidence. Payment consumes release facts from ledger.trades to generate account notices. Order recovery can still query the ledger. |
| payment.account_notices | Only backend pulls this stream. It delivers notices by event and chat_id to the merchant's private chat and bound group. |
| iam.business_ownership, iam.security | The owners still need to wire ownership transfers and payment pulls for the first stream, and settlement consumption for the second. |
| collection.sweeps, settlement.wallets, settlement.withdrawals, reconciliation.attestations | These streams still need producer or consumer wiring. The phase 2 demo covers simulated payments, deposits and escrow funds flows. |

On the validation host, point AIPAY_TEST_DATABASE_URL and AIPAY_TEST_REDIS_URL at isolated instances and run `make test-integration`. Retain both reports for each scenario and the corresponding service logs in the state directory.

## Merchant and upstream Telegram scenarios

Use the two-bot backend, IAM binding migration 21 and payment seller-notice migration 28. Run `demo setup seller` on an upgraded stack to bind the existing demo seller. For a new stack, complete normal demo setup first. Setup registers the seller on the merchant bot, checks the upstream username and deep link returned by the seller portal, redeems the one-time code in the upstream private chat, then checks the portal binding. Repeated setup reads the current binding. A disabled upstream bot produces a skip note.

Run a scenario with `python3 -B dev/native/stack.py demo run NAME`. Evidence goes to `demo/reports/NAME.json` and `.md`.

| Name | Evidence |
| --- | --- |
| `two-bots` | Sends the same update ID to both webhooks and matches each bot's reply in the same chat. Checks crossed secrets return 401 and commands from the other bot get its help or refusal. A missing upstream `chat_member` subscription produces a 503 while the merchant bot replies. Clearing the fault restores the upstream webhook. Kubernetes records a skip for fault injection. |
| `upstream-bot-bind` | Exercises the merchant hint, upstream redemption and spent-code refusal. Checks one global IAM identity, both bot bindings, portal and private unbind/rebind, group confirmation, a group balance query and private-only guidance. |
| `upstream-bot-online` | Matches channel list and detail to payment's version. Verifies offline and online transitions and their payment audit source, checks stale versions and incorrect TOTP, and compares seller order revisions across both A111 confirmation prompts. |
| `upstream-notices` | Joins sequenced payment events to sent backend delivery rows and private/group mock messages. Checks seller assignment, inventory cooldown, pending refund, opened and resolved dispute, and merchant payment and refund notices. Requires both payment notice switches. |

The notices scenario uses a refundable 1.00 CNY form-md5 order and two rejected 100,000.00 CNY EPay creates. It checks the eligible channel, online state, markup and available inventory before testing the shortfall. The rejected creates leave no orders. The dispute refund closes the funded order and the driver checks the original balance baseline. The online scenario finishes with the channel online, and the binding scenario leaves the seller bound.
