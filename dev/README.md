# Phase 2 local integration stack

Both entry points use the same service configuration generator. Check out the source repositories as sibling directories. Run all commands from the servicekit root. Both native transports and Compose run the Rust trade and verification gateways. Preparing and verifying their TOML requires Python 3.11 or later. The development HTTPS cashier forwards browser requests to upstream-sim. See the [demo checklist](demo.md) for validation dependencies and the steps still blocking the end-to-end funds flow.

## Native processes

You need Python 3.9+, Go 1.27, OpenSSL, psql, a dedicated PostgreSQL 18 development instance and a Redis cache. Go modules and verification material must already be available. In the current shell, set `AIPAY_DEV_POSTGRES_ADMIN_URL` and `AIPAY_DEV_REDIS_URL` to the actual postgres[ql]:// and redis[s]:// URLs for the admin connection and cache. The database URL supports a host, port, percent-encoded username/password, database name, sslmode, sslrootcert, connect_timeout and application_name. Use a private environment file or interactive secret input for values containing passwords.

```sh
python3 dev/native/stack.py prepare
python3 dev/native/stack.py refresh-market
python3 dev/native/stack.py verify
python3 dev/native/stack.py build --workspace
python3 dev/native/stack.py migrate
python3 dev/native/stack.py up
python3 dev/native/stack.py status
python3 dev/native/stack.py down
```

- `prepare` creates `../.local/dev/native/` exclusively. It checks certificates, public keys, signers and permissions before creating six service databases, two gateway databases and a separate `collection_dev` development database. It refuses to overwrite an existing directory. To generate configuration only, use `prepare --files-only`, then run `provision` with the same admin connection. If a database step fails, the generated material is retained. Retry with `provision`. Roles carry a stack marker. Provisioning refuses to take over existing roles with the same name or databases belonging to another stack. The admin URL is never persisted.
- Database names follow `aipay_<service>` and the migration role is the service name. IAM, ledger, payment and reconciliation run as non-owner `<service>_app` roles with privileges granted by migrations. Backend and settlement each use a separate development role. Notifier uses the payment binary with its own mTLS identity. upstream-sim uses in-memory storage. Neither has a database or migrations.
- The stack replaces the DB in the supplied cache URL and assigns Redis DBs 0–5 to backend, IAM, ledger, settlement, reconciliation and payment, respectively. Queues use a separate instance, with IAM on DB 1 and payment on DB 5. Set `AIPAY_DEV_QUEUE_REDIS_URL` to use an existing persistent queue instance configured with noeviction. If only the cache URL is set, the stack uses local `redis-server` and `redis-cli` binaries to manage a second instance on 127.0.0.1:6389 with AOF enabled and queue data in the state directory.
- `build` builds the Go services, development tools and the release binary from the sibling `upstream-gateway` repository. The gateway requires Cargo, Rust 1.99.1 and wasm-tools 1.263.0. Go uses each module's pinned versions by default. Before protobuf v0.18.0 is released, use `build --workspace`. The service owners use go.work at the workspace root. Development tools use a temporary go.work containing only dev/tools, servicekit, protobuf and observability. Use `--bin-dir <directory>` for a separate build.
- `upstream-gateway-trade` accepts only payment on 9107. `upstream-gateway-verification` accepts only reconciliation on 9108. Their databases are `aipay_upstream_gateway_trade` and `aipay_upstream_gateway_verification`, each with an owner of the same name. The gateways currently access development PostgreSQL over a private connection with `sslmode=disable`. Each gateway reads its KEK and authentication settings from `inputs/<instance>/gateway.toml` and its DSN from `env/<instance>.env`. The gateways run migrations at startup. The stack starts payment and reconciliation only after the TCP listeners are ready. If a gateway exits due to fencing, check its `logs/<instance>/process.log`, resolve the cause and run `up` again.
- All listeners bind to 127.0.0.1. The gRPC ports for IAM, ledger, settlement, reconciliation, payment and notifier are 9101, 9102, 9103, 9104, 9105 and 9115, respectively. The backend public, platform and seller listeners use 8080, 8081 and 8082. The simulated upstream API uses 9080. Browser cashier links use HTTPS on 9443. Clients need only trust this stack's `certs/ca.crt`. Restarting upstream-sim invalidates its existing simulated orders and cashier links.
- `up` waits for each service to become ready. It uses the owning service's CLI for gRPC (including `notifier healthcheck`), `/health/ready` for backend and `/healthz` for upstream-sim. The cashier forwards the latter probe over HTTPS. On failure, it cleans up only the processes it started successfully during that run. Logs are in `logs/<service>/` and child PIDs in `run/<service>.pid`. A private Unix socket delivers shutdown requests to the parent that holds the child process handles. External PostgreSQL, the cache and externally supplied queue instances receive no stop requests. `status` returns a nonzero exit code if a service is unready.
- Private environment files, 7-day certificates, persistent ES256 signing keys and public keys, EPay platform RSA material, sealing keys and upstream credentials are stored under `env/`, `certs/`, `inputs/` and `handoff/`. Directories use mode 0700 and files use 0600. Keep the full state together to continue development. Coordinate certificate reissuance and restart when certificates expire. Existing signature chains and sealed data still depend on the original business keys. Never print env files, private keys, database URLs, the full Compose configuration or responses from the simulator credentials endpoint.
- `AIPAY_DEV_CERT_DAYS` (1–30) sets the lifetime of the certificates `prepare` issues; unset or empty keeps the 7-day default. Long-running demo stacks use 30.
- `prepare` generates the first market data. Run `refresh-market` once before generating the deposit dataset or publishing any funds events. Each refresh uses the last completed UTC minute to generate a ten-minute quote for payment, two-source market data for reconciliation and one hour of coverage facts. Payment rereads the file for each quote. Reconciliation reloads changed market data files automatically. Refresh again during the demo when quotes or coverage are close to expiry.
- At startup, ledger loads `inputs/ledger/usd-rates.json` from `AIPAY_LEDGER_DEV_USD_RATES_FILE` and rereads it every 30 seconds by default. The file is a JSON array with one USDT/USD observation appended per market minute. `observed_at` is the start of that minute in UTC. `dev-a` quotes `1.0000` and `dev-b` quotes `0.9999`. Refreshing the same minute reuses the original record. If the append would exceed 64 KiB, the refresh reports an error and preserves the file. Archive older registered observations before retrying.
- To deliver merchant notifications, supply `AIPAY_NOTIFIER_EGRESS_PROXY` and `AIPAY_NOTIFIER_ALLOWED_HOSTS` before prepare and provide a receiving endpoint that matches the merchant address. The native demo uses a local CONNECT proxy on 3128 and the exact hostname localhost. The development bot has a local test token and webhook secret. Port 9081 is reserved for the test Bot API. The native driver provides both test endpoints. Browser Cookie handling is described below.

### Renewing native demo registrations

On a long-lived stack, run these phases when registrations expire or enter their final hour. For lifetimes under two hours the driver uses half the pinned lifetime as the renewal margin. Use the existing private demo state and keep the demo fixture running.

```sh
stack() { python3 -B dev/native/stack.py "$@"; }
stack demo setup registry
stack demo setup seller
stack demo setup channels
```

- `registry` checks both payment and reconciliation approvers and the backend approvers used by domain-pool or managed Telegram mode. Each owner permanently reserves enrolled credential IDs and public keys. Renewal registers a fresh software credential for the same person, IAM user and RP, using the pinned lifetime. Each dispute key uses its payment key's ID and credential, so expiring either renews that pair. IAM login and the non-expiring ledger registrations continue using the original authenticator.
- `seller` refreshes the driver's review for the same IAM enrollment in `inputs/payment/seller-reviews.json`. Payment reads it on each review lookup and picks up the change immediately. An expired review issued by another reviewer needs that reviewer's action.
- `channels` checks each selected channel's witnessed handoff against its sealed digest. It registers a replacement attestation for the same channel and digest. If the old attestation is still valid inside the margin, the driver first revokes it through the reconciliation owner CLI. An expired attestation can be replaced directly.

For an explicitly provisioned live EPay channel, use its original operator file and run `stack demo setup epay-live` to renew its attestation. Repeat the same setup phase after an interruption. Private state keeps the original `registry-start` and records each replacement before the owner ceremony. Existing registrations outside the renewal margin retain their validity windows.

### Native domain pool (A154)

The default is still the A153 single-domain cashier at `https://pay.aipay.test`. Enable pool mode for a new native stack with `python3 -B dev/native/stack.py prepare --domain-pool`. Upgrade a prepared native stack with `demo-config --domain-pool` while stopped. The upgrade reuses existing credentials, approvers' software keys and pool files.

Preparation generates `inputs/backend/domain-pool.json` for the `local` environment with a single `main` edge address of `127.0.0.1`. The default API and cashier hosts are `api.aipay.test` and `pay.aipay.test`, each with an initial weight of 100. The alternate hosts are `api2.aipay.test` and `pay2.aipay.test`. Backend clears the fixed cashier Origin and uses the admin WebAuthn RP ID and Origin. This mode ignores the single-domain setting `AIPAY_DEV_CASHIER_ORIGIN`. The driver keeps the actual link's Host and connects directly to the backend public listener at `127.0.0.1:8080`. Port `9080` belongs to upstream-sim. Development probes also connect directly to backend, so local DNS configuration is unnecessary.

Validation requires a backend version containing migration 000007 (after `wip/a154-backend` was merged), IAM migration 000023, the corresponding 12 IAM routes and a provisioned EPay simulator channel. Follow this page to build, migrate and start a separate validation stack. Keep `demo serve` running. Run the full `demo setup` on a new stack. If setup is already complete, run `demo setup registry`. Pool mode uses the backend owner connection to register the two existing approvers. Run `python3 -B dev/native/stack.py demo run domain-pool`. See the [domain pool acceptance table](demo.md#native-domain-pool-validation) for the eight checks and how the driver restores state.

### Portal origins and partner invitations

Set `AIPAY_DEV_PLATFORM_ORIGIN`, `AIPAY_DEV_SELLER_ORIGIN` and `AIPAY_DEV_CASHIER_ORIGIN` before native or Compose `prepare`. Their respective defaults are `https://admin.aipay.test`, `https://seller.aipay.test` and `https://pay.aipay.test`. An unset or empty variable uses its own default. Use three distinct lowercase HTTPS hostnames with at least two DNS labels and no port or trailing slash. The platform hostname is the WebAuthn RP ID. An existing stack keeps its prepared origins.

The driver reads `AIPAY_CASHIER_ORIGIN` from the prepared backend environment. Prepare leaves `AIPAY_EPAY_JSON_URL_INSTRUCTION` unset, so JSON creates use the upstream instruction by default. Existing scenarios also accept buyer cashier links when the backend wraps URL instructions. Older backends continue to use simulator links.

With a cashier-enabled backend, after setup, run `python3 -B dev/native/stack.py demo run cashier-submit`. It submits and pays one 2.00 order per EPay version, verifies each signed merchant return, and checks escrow release and final balances. [Scenario details](demo.md#buyer-cashier)

After native `demo setup`, use `stack.py demo invite platform EMAIL ROLE [ROLE...]` for platform staff. The IAM platform role names accepted by the command are `administrator`, `approver`, `finance`, `risk`, `operations`, `sre`, `support`, `technical_support`, `collection_operator` and `payment_access_reviewer`. Platform invitations work in either Telegram mode.

Use `stack.py demo invite seller EMAIL` for seller portal access. The setup seller’s email uses its existing account. Any other address opens a dedicated seller account and requires mock Telegram mode with the Bot API fixture running.

Both commands print the path to `STATE/demo/invitations/<invitation id>.json`. The directory has mode `0700` and each file has mode `0600`. Give the invitee the token privately. They accept the invitation at the origin recorded in the file and enroll their authenticator there. Sellers use TOTP and platform staff use WebAuthn.

#### Kubernetes invitations

Use the private state from a completed Kubernetes setup, a kubectl context for the same cluster and the `AIPAY_DEMO_NS_*` values used at setup. Set the merchant HTTPS origin to the value of `AIPAY_TOTP_ENROLLMENT_ORIGIN` in `backend-config`.

```sh
export AIPAY_DEMO_TARGET=k8s
export AIPAY_DEMO_PUBLIC_ORIGIN=https://api.example.com
kaivo-demo STATE SERVICEKIT invite platform [--reissue] EMAIL ROLE [ROLE...]
kaivo-demo STATE SERVICEKIT invite seller [--reissue] EMAIL
```

Both `backend-config` and `iam-config` must set `AIPAY_ENVIRONMENT=development`. Set `AIPAY_PLATFORM_ORIGIN` explicitly in `backend-config`, and also set `AIPAY_SELLER_ORIGIN` for a seller invitation. In `iam-config`, leave `AIPAY_IAM_EMAIL_DIRECTORY` unset and point `AIPAY_IAM_EMAIL_SMTP_ADDR` at `mailpit.<sim namespace>.svc:1025` or `mailpit.<sim namespace>.svc.cluster.local:1025`.

Either Telegram mode works. Administrator 1 issues the invitation. When IAM requires approval for the requested roles, administrator 2 approves it. Seller invitations are limited to the setup seller's email. Mailpit captures the message inside the cluster, so nothing is emailed to the invitee. The driver checks the token anonymously at the matching portal, writes the handoff, then removes every copy of that message from Mailpit (IAM delivers at least once). A cleanup warning means the handoff succeeded and a copy may still be in Mailpit. Repeating the command retries the cleanup.

The command prints only the path to `STATE/demo-k8s/invitations/<invitation id>.json` (file mode `0600`, directory mode `0700`). Give the file to the invitee privately. The token expires at the file's `expires_at`, according to IAM's invitation lifetime (24 hours by default).

Repeat the command to resume an interrupted handoff or see a published invitation's path and current status. To replace an unaccepted invitation, repeat the same request with `--reissue`. The driver revokes a still-live invitation, preserves any old file as `<id>.superseded.json`, and issues a new invitation. This also recovers an undelivered handoff after Mailpit loses its `emptyDir`. For an accepted invitation, manage the account's roles in the admin portal.

Keep ports 8080, 8081 and 8082 on Service `backend` and port 8025 on Service `mailpit`. The driver reaches the admin listener through `kubectl port-forward` to Service `backend` port 8081, so the edge admin IP allowlist does not apply to the driver. The invitee must open the platform origin from an allowed address. The other forwards reach the seller listener on 8082, Mailpit on 8025 and read-only IAM evidence through `business-pg-rw` on 5432. Offline tests exercise the portal and Mailpit contracts. Verifying the deployed Service ports, RBAC, SMTP delivery and invitee access through the edge requires a cluster.

### Upgrading a stack from before UG-4

Stop the stack, back up the databases, queue and entire private state directory, then move the old state directory out of the prepare target path. devcert reissues all identities each time. Pair the new stack with new databases, cache, queue and demo checkpoints. For a native stack, run `prepare`, `build --workspace` and `migrate` against an empty dedicated PostgreSQL instance. For Compose, rerun `prepare` and use a new Compose project name to create empty volumes (for example, add `-p aipay-ug4` to every command). `--add-missing-credentials` maintains only the older five-service stack. `demo-config` is only for stacks that already have the required identities and databases.

### Upgrading an existing stack to UG-7

A native gateway stack with form-md5 already configured can reuse its database, seller and `demo/state.json` during an in-place upgrade. Run the commands from the servicekit root in the target stack's workspace. Check that it contains the driver and controller for this round and that the sibling upstream-sim source supports `query_addtime_backdate_seconds`. Keep `stack.py demo serve` running in a separate terminal.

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

On a stopped stack, `epay-on` adds missing simulator accounts and private handoff material, updates callback paths and verification plugin mappings, and validates them offline. Credential field names come from the keys in the plugin manifest's `secrets` object. Under A136 ③, the EPay trade and verification instances each seal the same merchant KEY, read from the sole `merchant_key` field in `handoff/epay.json`. When upgrading an older file, it reuses the simulator's original KEY and preserves permissions. Reruns skip files that already meet the requirements. Run `epay-on` on a stopped native stack using either transport. Docker manages Compose containers separately.

`build --workspace` updates both kaivo-demo and the simulator. The controller copies go.mod and go.sum from the sibling upstream-sim repository into a temporary directory. It builds `./cmd/upstream-sim` with `GOWORK=off go build -mod=mod -modfile …` and writes it to the existing stack's `bin/upstream-sim`. If `stack coverage status` shows attestation, release and cancellation both require a valid attestation. You can run `stack coverage file` between `down` and `up` above.

`packages` builds four packages. `channels` reuses completed md5 steps, obtains two approvals to lower the old channel's upper limit to 100 minor units, then provisions EPay. If EPay is bound to old credentials, the driver reseals them and checks the trade credential reference and digest before `支付插件绑定` (payment plugin binding). For a same-ABI binding, if either differs, it obtains two approvals to update the current channel version and preserves its enabled state. seller-offline requires new 2.00 CNY orders to be rejected while EPay is offline. Changing only the priority would still let form-md5 accept them.

### Switching native demo channels from ABI v3 to v4

With v4-capable payment, reconciliation and gateways running, use the existing stack and its demo checkpoints. From the servicekit root, run the two phases in order.

```sh
stack() { python3 -B dev/native/stack.py "$@"; }
KAIVO_DEMO_PLUGIN_ABI=4 stack demo setup packages
KAIVO_DEMO_PLUGIN_ABI=4 stack demo setup channels
```

For each selected simulator channel, the driver checks the trade and verification bindings against their published manifests. A switch reuses an approved package with the same digest or obtains two approvals to publish it. Payment switches the plugin and its registered credentials in one approval request. Reconciliation applies any query configuration change before enabling the plugin. Each change requires two approvals. Repeat the channels command after an interruption. The setup report records the previous and resulting versions and package digests.

### EPay test upstream integration

Use gateway mode to verify a real 1.11 CNY payment, active order query and independent release. Complete the regular `demo setup` first. The operator supplies a credentials file with mode `0600` containing `EPAY_TEST_BASE_URL`, `EPAY_TEST_PID` and `EPAY_TEST_KEY`. The manifests of both released EPay packages must allow that host. Explicitly provision the test upstream.

```sh
export KAIVO_DEMO_EPAY_LIVE_FILE=/path/to/private/epay-test.env
python3 -B dev/native/stack.py demo setup epay-live
python3 -B dev/native/stack.py demo run epay-live
```

| Scenario | Routing and payment | Status |
|---|---|---|
| `epay-live` | The live channel accepts 111 minor units at priority 0. After checking the bound account, the driver prints the original upstream instruction for the payer. Reports strip upstream query strings and fragments and record buyer cashier links as `<origin>/c#<redacted>`. | Pending native run |

The integration uses an existing merchant V1 application to create an order at `/mapi.php`. The V1 response requires no RSA signature and can return a complete payment link containing `?pid=…&sign=…`. Backend's V2 response signing rejects raw `&` in field values. This has been reported separately as a backend issue.

Callbacks from the real upstream cannot reach the native stack. Payment polls unpaid orders at intervals of up to 10 minutes, so confirmation can take about 10 minutes after payment. The driver checks the local ledger every 15 seconds. `AIPAY_DEMO_EPAY_LIVE_WAIT` defaults to `30m`. After a timeout, rerun the original command to keep waiting for the same order.

After release and collection of gateway evidence, the driver automatically disables the test channel. If payment fails or the run is abandoned, use `python3 -B dev/native/stack.py demo setup epay-live-off` to stop new assignments. The command can be repeated and skips an already disabled channel. Disabling the channel neither closes orders nor issues refunds. Credentials stay in the native trade and verification gateway databases until the native stack is deleted.

### Rebuilding the native stack from scratch

If in-flight orders cannot be resolved (for example, the upstream is unreachable and the result stays unknown), you can reset the databases and rebuild. Stop the stack and `demo serve`. Rename the entire `../.local/dev/native/` directory to preserve it. Use the admin connection to back up each `aipay_*` database and `collection_dev` with `pg_dump -Fc`. Then delete those databases and the roles whose comments carry this stack's marker (`kaivo-development-<uuid>`). `prepare` refuses to take over old roles with the same names. Follow the steps at the start of this section to run `prepare`, `build --workspace` (or copy unchanged binaries from the backup directory), `migrate` and `refresh-market`. Start `demo serve` and `up`, then run `demo setup`.

- Other stacks may share the Redis cache. A rebuild does not require flushing it. Backend keeps Telegram update digests keyed by update_id in the cache for 24 hours. With fresh state, the driver starts numbering at the current time in milliseconds to avoid collisions with the old stack. If a stack created by an older driver gets webhook business code 403 (digest mismatch for `kaivo:telegram:<bot>:update:<id>`), delete the `kaivo:telegram:*` keys in the backend cache DB.
- `demo setup seller` writes seller review data automatically. See the operating notes below.

## Staging development material

Build `kaivo-stagingseed` from the servicekit root, then run the deploy bootstrap script. The generator reads managed objects from four staging namespaces in the current kubectl context. It delivers the material only through a stdout pipe. See the [deploy interface for servicekit development material](../../deploy/README.md#servicekit-开发材料接口) for objects, key names and mounts.

```bash
mkdir -p .bin
(cd dev/tools && GOWORK=off go build -trimpath -o ../../.bin/kaivo-stagingseed ./cmd/kaivo-stagingseed)
export KAIVO_STAGING_SEED="$PWD/.bin/kaivo-stagingseed"
(cd ../deploy && scripts/staging-bootstrap.sh)
```

Initial bootstrap applies 9 Secrets and 10 ConfigMaps individually. In the sim domain, `deposit-dataset/chain.json` initially contains only the genesis block so devchain can start before seller registration. Repeated bootstrap reuses the original private keys, credentials, signing activation times, seller review data and initialized market data. After an interruption, rerun bootstrap to recover shared material from surviving copies. Conflicting public registries, EPay keys or query credentials stop generation with a redacted diagnostic on stderr and empty stdout. If a public key remains but all copies of its private key are lost, restore the original private key. Run bootstrap, market updates and seller setup serially.

The staging seed stores `bot-token` (merchant, ID 10001) and `upstream-bot-token` (upstream, ID 10002) in both `backend-private` and `demo-fixtures-private`. Each token pairs its ID with 32 random bytes encoded as unpadded base64url. Only `backend-private` holds the two webhook secrets, `telegram-webhook-secret` and `telegram-upstream-webhook-secret`. Replaying a merchant-only seed adds the upstream credentials and preserves existing values. Either copy can restore a missing token. Conflicting copies, malformed credentials or a shared webhook secret stop generation.

With KMS enabled, iam, ledger, reconciliation, payment and backend each run `kaivo-stagingseed kms-export <service>` in a one-off cluster Job using their own ServiceAccount. Payment exports its event signing public key. Backend exports the portal cookie wrapping key. Its optional second sealing entry uses purpose `telegram`, its own KEK and filename `telegram-keys.json`. Existing cookie-only specs and matching exports remain valid. The staging seed keeps its mock env bots. The spec can direct iam to export the EPay V2 platform public key for publication in three namespaces. `KAIVO_KMS_SPEC_FILE` points to the spec supplied by deploy. `GOOGLE_APPLICATION_CREDENTIALS` points to the service's workload identity configuration. The Job writes the signing public keys and wrapped keys verified by unwrapping to stdout. Generate each service's export once. Save it as `exports/<service>.json` with the `keys.json` spec in the deploy repository. Set `KAIVO_STAGING_KMS_DIR` to this directory during local bootstrap to merge the exports offline. Repeated bootstrap uses the same exports. Key rotation is handled separately.

Market data uses the last completed UTC minute and deduplicates each source within a minute. The Bash commands below update only four market data keys across three ConfigMaps. A separate field manager takes ownership of those keys, preserving `seller-reviews.json` in the same `payment-inputs` ConfigMap. If ledger history reaches 64 KiB or market data reaches 1 MiB, archive completed minutes before refreshing.

```bash
set -o pipefail
read -r -a kube <<< "${KUBECTL:-kubectl}"
"$KAIVO_STAGING_SEED" market |
  "${kube[@]}" apply --server-side --field-manager=kaivo-staging-market --force-conflicts -f -
```

`KUBECTL` can be set to `limactl shell kaivo-k3s sudo k3s kubectl`. The generator splits it on whitespace. The generator, driver and bootstrap script must target the same cluster. Ports 8081, 8082 and 3128 on `demo-fixtures.kaivo-sim.svc.cluster.local` are reserved for the mock Bot API, merchant receiver and CONNECT proxy, respectively.

## K8s escrow demo

Run in a dedicated development staging environment. One `setup` completes IAM registration, development review, deposit funding, and channel and merchant provisioning. The default sample deposits 1,000 USDT for the seller. Before proceeding, the driver checks that both the collection wallet and the seller portal's available balance increased by 1,000,000,000 micro-units.

### Preparing the environment

- Deploy must supply images and manifests containing this version of the tools and complete seeding, migrations and deployment. The business, ledger and verification domains keep their own CNPG instances. The sim domain adds `sim-pg/collection_dev`, devchain and devcollection. Ledger and reconciliation must be able to subscribe to and verify `collection.deposits`. Backend SMTP uses Mailpit.
- Install Python 3 and kubectl. The tools image build context includes the servicekit root module and dev/tools.
- The kubectl identity needs permission to read Deployment, Service, Pod, Secret and ConfigMap objects, create and delete owner Pods, read their logs, use pods/portforward, create or patch development input ConfigMaps, apply market data with server-side apply, and patch and watch the three deposit Deployments. CNPG policies allow the corresponding `<service>-admin` Pods. The sim database uses `collection-admin`.
- Fixtures use one replica and mount their state directory with `emptyDir.medium: Memory`. NetworkPolicy allows backend to reach the fixture on 8081 and notifier on 3128. Control port 8088 listens only on Pod loopback. Payment and reconciliation mount their reloadable inputs as directories.

| Variable | Default and purpose |
|---|---|
| `AIPAY_DEMO_TARGET` | `k8s` selects staging. The default runs the native stack. |
| `KUBECTL` | Defaults to `kubectl`. Supports multiword Lima commands. Use a wrapper script for arguments containing spaces. |
| `KAIVO_STAGING_SEED` | Generator used to refresh market data. Use the same version as bootstrap. |
| `AIPAY_DEMO_CONFIGMAP_SYNC` | Defaults to `75s`. Time to wait for kubelet to project updated inputs. Accepts positive durations such as `90s` and `2m`, up to 10 minutes. |
| `AIPAY_DEMO_NS_BUSINESS`, `AIPAY_DEMO_NS_LEDGER`, `AIPAY_DEMO_NS_RECONCILIATION`, `AIPAY_DEMO_NS_SIM` | Default to `kaivo-business`, `kaivo-ledger`, `kaivo-reconciliation` and `kaivo-sim`, respectively. Manifests, seed, fixtures and driver use the same names. |
| `AIPAY_DEMO_PORT_BASE` | First of eight consecutive local ports for the portals, Mailpit, fixture control and PostgreSQL. Default 18080. |
| `AIPAY_DEMO_SIM_PORT` | Local loopback port for simulator control, queries and cashier requests. Default 9080. Use 1–65535 outside the eight-port base range, for example 19080 alongside a native stack. |
| `KAIVO_DEMO_PLUGIN_PACKAGES` | Optional prebuilt Rust package directory for gateway mode. Each selected code has a directory containing `manifest.json`, `plugin.wasm` and `fixtures/`. The manifest declares the ABI. Prebuilt v4 packages also need the sibling gateway repository containing their source commit. |
| `KAIVO_DEMO_PLUGIN_ABI` | Native and Kubernetes. Empty or unset prefers v3 in `guest/plugins/<code>/` and falls back to v4 in `plugins/<family>/{trade,verify}/`. Set `3` or `4` to require that ABI, including for prebuilt packages. Historical tags always use v3. Trade and verification must use the same ABI within a family. |
| `AIPAY_DEMO_FIXTURE_DIR` | Fixture state directory in the container. Defaults to `/tmp/demo`. |

### Always-on environment

Use a dedicated development deployment and a separate driver state directory. Set the seed profile before full bootstrap and the driver settings before the first setup. Native and Kubernetes share only the channel selection and registration lifetime settings below.

| Variable | Default and purpose |
|---|---|
| `AIPAY_DEMO_CHANNELS` | `sim_form_md5,epay_v1`. Set exactly `sim_form_md5` to provision only the MD5 trade and verification packages and accounts. |
| `AIPAY_DEMO_REGISTRATION_VALIDITY` | `168h`. Go duration from `1h` through `8760h` in whole seconds, used for approvers, credential attestations and seller reviews. |
| `AIPAY_DEMO_RISK_HOLD` | Kubernetes release hold, pinned at setup. Use a whole-second Go duration from `2m` to `1h`. New and older setups default to `2m`. Native uses `20s`. |
| `AIPAY_DEMO_PUBLIC_ORIGIN` | Required for Kubernetes `smoke` and `invite`. Canonical public HTTPS origin of the merchant API. |
| `AIPAY_DEMO_UPSTREAM_ORIGIN` | `http://upstream-sim.<sim namespace>.svc.cluster.local:9080`. Both selected manifests must allow the gateway hostname. HTTPS requires MD5-only selection. |
| `AIPAY_DEMO_CASHIER_ORIGIN` | `http://127.0.0.1:9080`. An override must match the simulator Secret's `base_url`. An HTTPS upstream requires an HTTPS cashier matching that value. A public HTTPS cashier uses system trust. Simulator control always uses the port-forward. |
| `AIPAY_DEMO_NOTIFY_ORIGIN` | `http://demo-fixtures.<sim namespace>.svc.cluster.local:8082`. Set this on the driver and the `serve-k8s` Pod. The receiver accepts both the Service Host and this origin's Host. |
| `AIPAY_DEMO_CALLBACK_CIDRS` | Running simulator Pod IPs. An override is a nonempty, lexically sorted, comma-separated list of unique, masked CIDRs. Both IPv4 and IPv6 accept prefixes longer than zero. |
| `AIPAY_DEMO_BACKEND_APPROVERS` | `false`. Set `true` to register both backend approvers through the backend owner Pod. |
| Backend `AIPAY_TOTP_ENROLLMENT_ORIGIN` | `https://merchant.aipay.test`. Merchant browser and enrollment origin. Use a distinct hostname from the portals and cashier, including cashier hosts in the domain pool. |
| `KAIVO_STAGING_PROFILE` | Only the full bootstrap reads this variable. It defaults to `staging` and also accepts `beta`. The following four settings belong to beta. |
| `KAIVO_STAGING_NOTIFIER_PROXY` | Required in beta. Use `http://<service>.<namespace>.svc[.cluster.local]:<port>` for the notifier's egress proxy. The service must differ from the fixture. |
| `KAIVO_STAGING_NOTIFIER_HOSTS` | Required in beta. Comma-separated, lexically sorted, unique lowercase public DNS names. |
| `KAIVO_STAGING_SIM_ORIGIN` | Required in beta. Canonical public HTTPS origin for simulator cashier links. |
| `KAIVO_STAGING_BOT_API_BASE_URL` | Unset omits `backend-inputs/bot-api-base-url`. Set `fixture` while setup needs the mock Bot API. |

Driver origins accept canonical `scheme://host[:port]` with no default port, credentials, path, query or fragment. HTTPS accepts lowercase DNS hostnames. HTTP requires a `*.svc.cluster.local` host, with an additional `127.0.0.1:<port>` option for the simulator cashier. The sample merchant keeps its own operating domain and payment return URL.

```sh
export KAIVO_STAGING_PROFILE=beta
export KAIVO_STAGING_NOTIFIER_PROXY=http://notifier-egress.kaivo-beta-business.svc:3128
export KAIVO_STAGING_NOTIFIER_HOSTS=sim.beta.kaivoo.ai
export KAIVO_STAGING_SIM_ORIGIN=https://sim.beta.kaivoo.ai
export KAIVO_STAGING_BOT_API_BASE_URL=fixture

export AIPAY_DEMO_TARGET=k8s
export AIPAY_DEMO_NS_BUSINESS=kaivo-beta-business AIPAY_DEMO_NS_SIM=kaivo-beta-sim
export AIPAY_DEMO_NS_LEDGER=kaivo-beta-ledger AIPAY_DEMO_NS_RECONCILIATION=kaivo-beta-reconciliation
export AIPAY_DEMO_CHANNELS=sim_form_md5 AIPAY_DEMO_REGISTRATION_VALIDITY=2160h
export AIPAY_DEMO_UPSTREAM_ORIGIN="$KAIVO_STAGING_SIM_ORIGIN"
export AIPAY_DEMO_CASHIER_ORIGIN="$KAIVO_STAGING_SIM_ORIGIN"
export AIPAY_DEMO_NOTIFY_ORIGIN=https://sim.beta.kaivoo.ai
export AIPAY_DEMO_CALLBACK_CIDRS=203.0.113.10/32
export AIPAY_DEMO_BACKEND_APPROVERS=true
```

Register the nodes' public addresses as seen by the edge in `AIPAY_DEMO_CALLBACK_CIDRS`. Re-register the addresses when a node is replaced. Queries keep orders moving in the meantime. On `sim.beta.kaivoo.ai`, the edge must route only the exact path `/notify` to the fixture. When backend omits the Telegram webhook URL, the driver configures the mock webhook at `<merchant origin>/telegram/webhook`. Beta seeds only `md5-demo` and omits `reconciliation-handoff/epay.json`. Both fixture bot credentials are retained. Rebootstrap checks the existing simulator origin and account set before emitting manifests. After setup, unset `KAIVO_STAGING_BOT_API_BASE_URL` and rebootstrap with the same apply field manager to remove its previously owned key.

The driver pins both settings in private state. Later invocations inherit them, and conflicting overrides stop before provisioning. Older state implies both channels and an existing `registry-start` implies 168 hours. Keep simulated EPay out of environments that will add a real EPay channel. Two accounts with one channel code stop all callbacks for that code. Channel configurations are append-only, so removing a mistakenly created account requires rebuilding the database.

The 365-day limit belongs to the driver. Payment and backend approvers, reconciliation approvers and dispute approvers, credential attestations and seller reviews accept a finite expiry after their start or issuance. Ledger approvers have no expiry. Reconciliation refuses a second active attestation for the same credential digest. Wait for expiry or revoke the active attestation before replacing it.

For real market feeds, set the CronJob container's `command` to `["kaivo-stagingseed", "coverage", "apply"]` and set its schedule to `"*/30 * * * *"` (every 30 minutes). Set `AIPAY_ENVIRONMENT=development` and `AIPAY_DEMO_NS_RECONCILIATION` in the Pod and mount its Kubernetes API token and CA. Bind its ServiceAccount to a Role in the reconciliation namespace with this single rule. Bootstrap must already have created the ConfigMap.

```yaml
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["reconciliation-inputs"]
    verbs: ["patch"]
```

`kaivo-stagingseed coverage` prints the same manifest offline. Each refresh covers one hour from generation. Forced server-side apply as `kaivo-coverage` transfers ownership of only `data.coverage.json`. The four-key `market` procedure above can run later and reclaim that key while preserving other fields and market history. Reconciliation refuses development coverage files in production.

For owner URIs with a Pod-local `sslrootcert`, the driver reads `<domain>-pg-ca/ca.crt` and verifies the URI hostname over the loopback forward. CI can exercise the TLS and HTTP paths locally. Live cluster RBAC and field ownership, the deployed CNPG CA and hostname, and real Telegram delivery require deployment validation.

### Smoke after switching to real Telegram

Use the existing setup state, funded seller, V2 merchant application and notification fixture. Run with the demo merchant and seller idle. Keep routing configuration stable during the run. The enabled simulator account must be the only channel account whose alipay amount range includes 1.00 CNY.

```sh
# Kubernetes: keep the namespace, simulator, cashier and notify settings used at setup.
export AIPAY_DEMO_TARGET=k8s
export AIPAY_DEMO_PUBLIC_ORIGIN=https://api.example.com
kaivo-demo "$STATE" "$SERVICEKIT" smoke -o smoke.json
```

On native, leave `AIPAY_DEMO_PUBLIC_ORIGIN` unset and use the same command with the native state. The driver uses the scenario's local public listener and merchant or domain-pool Host. On Kubernetes, signed merchant requests use the public origin with system TLS roots and direct connections. A redirect, HTTP 421 or a `Kaivo-API-Base` header stops the run. Check the ingress assignment and saved order before resuming. Kaivo cashier links use their configured HTTPS cashier host. The simulator cashier uses `AIPAY_DEMO_CASHIER_ORIGIN`. Simulator control, fixture evidence and database reads still use port-forwards. Smoke refreshes demo market inputs only when payment's configuration sets `AIPAY_PAYMENT_DEV_RATE_FILE`. Otherwise the running market feed must supply a fresh quote.

The ten report steps cover the simulator configuration, idle baseline, signed V2 create, actual channel account and amount, reservation, simulator payment, independent release after the risk deadline, balance deltas, verified fixture notification and signed paid query. Ledger balances use micro-USDT. For escrow Q, merchant proceeds N and fees F, the required changes are seller −Q, merchant +N and the three fee accounts together +F. Signed merchant info must agree with ledger before and after payment. The report identifies acknowledged simulator callbacks. Payment can take ten minutes to query an unpaid order. Smoke allows twelve minutes for that query and ledger verification. A verified payment advanced by query also passes. Callback reception is proved only when an acknowledgement appears. Telegram, portal sessions, EPay V1 and its IP allowlist are outside this check.

Each successful invocation leaves Markdown and JSON in `reports/smoke/<merchant-order-number>.*` under the target's driver directory and clears its private run checkpoints. `-o FILE` also exports Markdown, or JSON for a `.json` filename. Repeat `smoke` to resume the order in `smoke/current` using its saved baseline. An ambiguous create is sent at most three times per invocation, always with the same merchant order number. After success, the next invocation creates a fresh order. To abandon a failed run, use `kaivo-demo STATE SERVICEKIT smoke --new [-o FILE]`. The driver refuses while the saved order is RESERVED and records the abandoned merchant order number when starting its replacement.

### Kubernetes gateway overlay

Use a fresh staging gateway deployment or one whose service owners have migrated the plugin registrations and credentials. Reconciliation records its mode in `reconciliation_verification_mode`. Keep the private demo state with the deployment that created it. Deploy owns the gateway overlay, database migrations, per-role databases and wrapped keys. Follow its bootstrap and rollout procedure before running setup. [Deploy gateway overlay](../../deploy/k8s/staging/gateway/README.md)

| Deployed setting | Gateway overlay value |
|---|---|
| `payment-config/AIPAY_UPSTREAM_GATEWAY_ADDRESS` | `upstream-gateway-trade.kaivo-business.svc:9107` |
| `reconciliation-config/AIPAY_RECONCILIATION_UPSTREAM_GATEWAY_ADDRESS` | `upstream-gateway-verification.kaivo-reconciliation.svc:9108` |
| `reconciliation-config/AIPAY_RECONCILIATION_PLUGIN_CHANNELS` | `{"sim_form_md5_verify":"sim_form_md5","epay_v1_verify":"epay_v1"}` |
| `payment-config/AIPAY_PLUGIN_CALLBACK_URL` | `http://backend.kaivo-business.svc:8080/callback/{channel_code}`. Payment expands the path per order. The simulator sends GET to `/callback/epay_v1` and POST to `/callback/sim_form_md5`. |
| `payment-config/AIPAY_PLUGIN_INSTRUCTION_TTL` | Defaults to `10m`. Payment accepts 1s–24h at microsecond precision and supplies the instruction deadline. Both EPay accounts store `unpaid_timeout_seconds` as a decimal string. V3 counts from creation and uses the rounded-up TTL plus 3600 (default `"4200"`). V4 counts from the deadline and uses `"3600"`, validated against each package’s integer declaration. |

Setup and scenarios require both deployed gateway addresses. The overlay uses upstream-gateway v0.8.0, which migrates in a separate owner Job and runs as an application role, payment `c65983b` or later and reconciliation `0ce1baa` or later. Earlier builds reject the simulator's http cashier link in gateway mode, so orders stay unknown or are never released. Mount a projected ServiceAccount token for each caller with audience `kaivo:upstream-gateway-trade` or `kaivo:upstream-gateway-verification`, respectively. The two gateways verify issuer, audience and caller identity on plaintext gRPC. Allow DNS and development-only private HTTP from both roles to `http://upstream-sim.kaivo-sim.svc.cluster.local:9080`, and simulator callbacks to backend. Keep `AIPAY_PLUGIN_TEST_ONLY_ALLOW_HTTP=true` on payment, `AIPAY_RECONCILIATION_VERIFICATION_ALLOW_HTTP=on` on reconciliation and `AIPAY_EPAY_TEST_ONLY_ALLOW_HTTP_CASHIER=true` on the development backend. In gateway mode the payment and reconciliation switches only admit http payment links in upstream results. Channel setup registers the simulator Pod IPs for callbacks.

Use the sibling upstream-gateway checkout or set `KAIVO_DEMO_PLUGIN_PACKAGES`. The driver checks the exact simulator hostname, including `AIPAY_DEMO_NS_SIM` overrides, in each v3 package's `domains`. Minimum v3 manifest versions are **0.3.1** for `sim_form_md5`, `sim_form_md5_verify` and `epay_v1`, and **0.2.1** for `epay_v1_verify`. The JSON/RSA pair also gained the staging domain in 0.3.1. The default selection installs the form-md5 and EPay pairs.

ABI v4 RC 1 packages use the source revision’s `pluginctl lint`, `verify` and JSON `inspect` at staging and upload. The driver uses the inspected package digest. Each endpoint must take its base URL from the channel's `gateway` config. The configured simulator needs HTTPS and a hostname in the endpoint's `hosts`, or its exact authority (including any port) in the serving gateway's `development_hosts`. Setup and upload read `gateway.toml` from the trade ConfigMap in the business namespace or the verification ConfigMap in the reconciliation namespace. Use a single top-level line such as `development_hosts = ["upstream-sim.kaivo-sim.svc.cluster.local:9080"]` in development mode. Set `enabled_capabilities` on one top-level line in the same format. Every inspected capability must be enabled on the serving gateway. Omitting the key admits only `abi.v3@1`. V4 payment enables include the registered credentials reference, digest and trade configuration. Verification applies a differing query configuration through an account approval before enabling the plugin.

Native preparation and `demo-config` enable the implemented capabilities and add `127.0.0.1:9080` to the generated development hosts when the sibling gateway checkout has a v4 trade manifest and the stack's built `bin/upstream-gateway` (if any) knows both keys. Gateways built before upstream-gateway `1065c5d` refuse them, so rebuild the stack's binaries before running `demo-config`. End-to-end v4 installation requires v4 support in payment and reconciliation.

Bootstrap with this version of `kaivo-stagingseed`. The existing `upstream-sim-private/config.json` gains the `epay-demo` account (style `epay-v1`, numeric PID 1001). `reconciliation-handoff/epay.json` holds its `merchant_key` for independent sealing in the two gateways. Form-md5 uses its existing simulator trade key and `reconciliation-handoff/query.json`. The shared `iam-inputs/routes.json` authorizes `POST /api/v1/platform/channel-accounts/credentials` with `payment.channel.manage` for payment.

Use an upstream-sim image containing `db63a80` for the seeded EPay account and **`0c27af7` or later** for the full demo. The latter adds per-order `query_addtime_backdate_seconds` for A140 cancellation. Roll out the reseeded simulator and IAM routes before creating orders. The simulator continues advertising cashier links at `http://127.0.0.1:9080`. The driver validates that origin and connects through its selected local port.

### Running escrow scenarios on fresh staging

Run the following Bash commands from the servicekit root. The driver saves login sessions, approval credentials and setup checkpoints in a private state directory. As with the native driver, the current user must own the directory and its mode must be 0700. You can mount a memory filesystem (tmpfs) there first to keep checkpoints off disk. Lima port forwards must be reachable from the host's loopback address.

```bash
set -euo pipefail
umask 077
export SERVICEKIT="$PWD"
export STATE="$PWD/../.local/k2-staging"
mkdir -p -m 700 "$STATE" && chmod 700 "$STATE"
# Optionally mount a memory filesystem on the empty directory to keep checkpoints off disk (requires sudo).
#   macOS: sudo mount_tmpfs -s 1g "$STATE" && sudo chown "$(id -u):$(id -g)" "$STATE" && chmod 700 "$STATE"
#   Linux: sudo mount -t tmpfs -o "size=1G,exec,nodev,nosuid,mode=0700,uid=$(id -u),gid=$(id -g)" tmpfs "$STATE"

export GOWORK=off GOPROXY=off GOFLAGS=-mod=mod
mkdir -p "$STATE/bin"
(cd dev/tools && go build -trimpath -o "$STATE/bin/kaivo-demo" ./cmd/kaivo-demo &&
  go build -trimpath -o "$STATE/bin/kaivo-stagingseed" ./cmd/kaivo-stagingseed)
export KAIVO_STAGING_SEED="$STATE/bin/kaivo-stagingseed"
```

For an installed gateway overlay, select the same context used for bootstrap. The simulator port below can be used while the native stack is running.

```bash
export KUBECTL="kubectl --context=${KAIVO_DOKS_CONTEXT:?set the staging context}"
export AIPAY_DEMO_SIM_PORT=19080
```

Run setup and scenarios against the selected deployment.

```bash
export AIPAY_DEMO_TARGET=k8s
demo() { "$STATE/bin/kaivo-demo" "$STATE" "$SERVICEKIT" "$@"; }
demo setup -o "$STATE/setup.md"
for scenario in main cancel refund-before-release refund-after-release dispute \
  dispute-refund-before-release dispute-return-paid dispute-refund-after-release manual-refund manual-refund-failure late-payment; do
  demo run "$scenario" -o "$STATE/$scenario.md"
done
```

`demo setup` packages and publishes both plugin pairs. The 2.00 orders in `main`, `cancel`, `dispute`, `seller-offline`, `bot-notices`, `statement` and `archived-work` use EPay. Run each with `demo run SCENARIO`. The 1.00 refund orders use form-md5. The duplicates and ledger process-control scenarios require the native stack.

Run `demo setup seller` separately to resume the seller phase. The driver merges the IAM registration digest into payment's development review list, refreshes market data and publishes the same chain, receipts and address bindings. It restarts devchain, devcollection and reconciliation in order, waiting for each to become ready. Ledger keeps running after its deposit subscription is enabled. The driver starts `ledger-admin` to register the wallet and `collection-admin` to sign the normal receipt. It waits up to 90 seconds for the credit. The same staging environment retains the first seller and original block times. `demo run deposits` and seller setup share a deposit checkpoint.

State is in `$STATE/demo-k8s/`. If you mounted a memory filesystem, unmounting it discards the private checkpoints. Setup, individual phases and run support `-o`. A .json extension selects JSON output. All others select Markdown. Dispute refund checks span databases and cover reservation IDs, sequence numbers, ruling digests, manual reviews, signed authorizations and business balances. Run `refund-insufficient` separately to test insufficient available merchant funds. It requires a sample where the merchant has independently spent funds. Duplicate receipts, `ledger-reader` and `ledger-matches` remain native-stack only. The channel registers the simulator Pod's exact IP as its callback source. If the Pod IP changes, update it through the original approval process.

### In-cluster fixtures

Run `/app/kaivo-demo serve-k8s [STATE_DIR]`. Mount `demo-fixtures-private/bot-token` read-only at `AIPAY_TELEGRAM_BOT_TOKEN_FILE` and, for the upstream bot, `demo-fixtures-private/upstream-bot-token` at `AIPAY_TELEGRAM_UPSTREAM_BOT_TOKEN_FILE`. The fixtures use these tokens at startup and to verify configuration requests. The merchant webhook URL defaults to `https://merchant.aipay.test/telegram/webhook`.

| Port | Behavior |
|---|---|
| 8081 | Mock Bot API. Checks tokens and records messages, documents and deletions. |
| 8082 | POST /notify on the specified Service host. Verifies the merchant PID and signature. |
| 3128 | Allows CONNECT only to port 8082 on the fixture Service. |
| 8088 | Pod loopback. GET reads messages, notifications, connections and documents. POST /config uses Bearer authentication to update the in-memory webhook and merchant signature verification material. |

The driver synchronizes the fixtures after port-forward is established, and again after merchant keys are issued or updated. After a Pod restart, the next driver run reloads the verification material.

## Native gRPC transport

The default is mTLS. To test the K8s identity path, prepare the native stack and build versions of iam, ledger, payment (including notifier), reconciliation and backend that use the v0.8.0 transport API. Before release, build from the sibling workspace.

```sh
stack() { python3 -B dev/native/stack.py "$@"; }
stack down
stack deposits-off
stack build --workspace
stack transport plaintext
stack transport status
stack up
stack status
# Switch back to the default mode
stack down
stack transport mtls
```

Check `stack transport status` at any time. Stop all managed processes, including the separate ledger reader, before switching. If the stack was already prepared for plaintext, rerun `stack transport plaintext` once while stopped to update the existing gateways and clients. Both transports reuse the same gateway addresses, databases and KEKs.

In plaintext, payment and reconciliation call their respective gateways with service tokens. Settlement and the deposit tools still require mTLS. Disable deposits before switching to plaintext. The cashier and its health probe continue using HTTPS and the stack CA.

The controller starts `kaivo-devtoken` before the gateways and stops it last. The issuer keeps its signing key in `native/token-issuer/issuer.key` with mode 0600. It creates a file for each caller and target in `PEERS` and `GATEWAYS` under `native/tokens/<caller>/<target>`. Tokens expire after ten minutes and rotate every four minutes. Each caller receives its own token directory. The gateways verify tokens with `token-issuer/jwks.json`, issuer `kaivo-native` and namespace `local`. Notifier uses its own identity, and the second ledger reader uses ledger's identity. The controller keeps the TLS settings on disk for the switch back to mTLS. Compose uses mTLS.

## Native telemetry and logs

A prepared stack defaults to file logging with telemetry off. Run `down`, select the mode, then run `up`. Switching modes updates the stack state immediately and can reuse existing service env files.

```sh
stack() { python3 -B dev/native/stack.py "$@"; }
stack down
stack telemetry on
stack telemetry status
stack up
stack status
```

Native telemetry requires an installed `otelcol-contrib` or `otelcol` and a Prometheus build with an OTLP receiver and resource attribute promotion. When running `telemetry on`, you can set `AIPAY_DEV_OTELCOL_BIN` and `AIPAY_DEV_PROMETHEUS_BIN` to the executables. The controller writes the resolved paths to the private `native/telemetry.json`. Collector and Prometheus start before the service processes and listen on loopback ports 4317 and 9090, respectively. Configuration is in `native/telemetry/`. Prometheus stores two days of data in `native/data/prometheus/`.

For an external collector, use `stack telemetry on --endpoint https://collector.example:4317`. The endpoint must include a host and port. The stack configures Go services with the metrics endpoint, the `local` environment, a `5s` export interval and a `3s` export timeout. The timeout must be shorter than the interval. The stack grants plaintext permission only for an external non-loopback HTTP endpoint. Use `stack telemetry off` to disable telemetry. Stop the stack before switching modes. You can run `telemetry status` at any time.

Once a service with a metrics provider is running and has handled calls, run the following PromQL in the local Prometheus at `http://127.0.0.1:9090`.

```promql
kaivo_service_ready{deployment_environment_name="local"}
sum by (rpc_service, grpc_code) (rate(kaivo_rpc_server_duration_seconds_count[5m]))
kaivo_queue_tasks{state="pending"}
```

`stack logs stdout` switches to stdout for verification. `stack logs file` restores file logging. In stdout mode, the supervisor writes JSON from services that support this setting to `native/logs/<service>/process.log`. New native and Compose env files both default to `AIPAY_LOG_OUTPUT=file`. The output depends on the logging and metrics versions each service binary uses.

## Phase 2 demo driver

Use the native process stack. Prepare, build and migrate from the servicekit root as described above. For a native gateway stack already provisioned with form-md5, see the [UG-7 in-place upgrade steps](#upgrading-an-existing-stack-to-ug-7).

In one terminal, start the mock Telegram API, merchant receiver and CONNECT proxy. Leave them running.

```sh
python3 -B dev/native/stack.py demo serve
```

Start the services in another terminal. The driver restarts this stack during the deposit phase. upstream-sim uses in-memory storage, so run order scenarios after deposits finish.

```sh
stack() { python3 -B dev/native/stack.py "$@"; }
stack refresh-market
stack up
stack demo setup
stack demo run main
stack demo run cancel
stack demo run a144-not-sent
stack demo run a144-not-found
stack demo run a145-never-sent
stack demo run a145-stale-binding
stack demo run a145-unpaid-before-t
stack demo run a145-late-payment
stack demo run a145-refusals
stack demo run k-query-transient
stack demo run k-ledger-cancel-event
stack demo run dispute-return
stack demo run dispute-return-paid
stack demo run dispute-paid-release
stack demo run dispute-paid-refund
stack demo run dispute-paid-race
stack demo run ledger-adjustment
stack demo run ledger-approvals-inbox
stack demo run settle-refunds
stack demo run refund-before-release
stack demo run refund-after-release
stack demo run manual-refund
stack demo run manual-refund-failure
stack demo run late-payment
stack demo run dispute
stack demo run dispute-refund-before-release -o ../.local/dev/native/demo/reports/dispute-refund-before-release.md
stack demo run dispute-refund-after-release -o ../.local/dev/native/demo/reports/dispute-refund-after-release.md
stack demo run duplicates
stack demo run seller-offline
stack demo run bot-notices
stack demo run archived-work -o ../.local/dev/native/demo/reports/archived-work.md
stack demo run statement -o ../.local/dev/native/demo/reports/statement.md
# Requires the merchant to spend funds independently until its available balance is below this order's net amount N
stack demo run refund-insufficient
```

- `stack demo run settle-refunds` scans the demo seller's refunds awaiting evidence or review or still in the objection window, including older orders. The driver submits a demo PNG for the original order amount, completes TOTP and two-person WebAuthn review, then waits for verification authorization and ledger posting. It checks that the seller's available balance increases by Q and the refund reservation falls to zero. Rerun the same command to resume after an interruption.
- Stop an existing native stack and run `python3 -B dev/native/stack.py demo-config` from the servicekit root containing this round's code in the target workspace. It updates IAM routes, enables payment refund notifications and sets both payment's objection window and reconciliation's minimum objection window to 10 seconds. Start the updated kaivo-demo and the migrated services.
- upstream-gateway v0.8.0 and later no longer migrate on start by default. Native and Compose gateway configs set `migrate_on_start = true`, and `demo-config` adds it to configs written before v0.8.0. A database that reports a schema version other than the gateway's expected version needs this switch or `upstream-gateway migrate` before the gateway starts.
- Run an individual phase with `demo setup [iam|registry|packages|seller|channels|merchant]`. A plain `demo setup` runs them in order and stops at the first failure. Package setup supports Rust ABI v3 and v4. For v4, remove a trailing `_verify` from the code and replace underscores with hyphens to get the family directory. For example, `epay_v1_verify` uses `plugins/epay-v1/verify/`. Native and Compose require the trade gateway address in `payment.env`. Kubernetes checks both gateway addresses. [Package tools and layout](demo.md#gateway-packaging-and-credentials)
- Gateway setup publishes `epay_v1`, `epay_v1_verify`, `sim_form_md5` and `sim_form_md5_verify`. Orders of 101–10000000 cents use EPay (`epay-demo`, PID 1001) and 1–100 cents use form-md5 (`md5-demo`).
- `a144-not-sent` and `a144-not-found` each create a 2.00 CNY order. They run only on the native stack with both gateways and the upstream-sim test control API enabled. The first pauses the listener for 3 seconds and checks that order creation is authorized again, the order is paid and funds are released. The second drops one create, checks that escrow remains reserved, then reaches the unpaid deadline. On ABI v3 it uses payment's development-only `dev backdate-create` to move the last create time back by T + 120 seconds. On v4 it waits for the original order to age. It waits for two independent missing-order checks and the return of funds. This backdating command is prohibited in staging and production.
- After a gateway upgrade, existing channels and verification accounts still use their original plugins. Before creating an order, both A144 scenarios read the bindings. If the versions are too old, the driver builds packages from the sibling upstream-gateway HEAD, publishes and switches to `epay_v1` ≥ 0.4.0 and `epay_v1_verify` ≥ 0.3.0 with two approvals, then reads back the versions and package digests. Use gateway source containing these versions, the A144 simulator, payment with migration 000021 and reconciliation with migration 000018.
- `a145-never-sent` pauses the simulator listener for 60 seconds and force-closes a 2.00 EPay order while payment is retrying an unsent create. It counts eligibility retries, checks for later dispatch grants and transmitted creates, and follows two independent missing-order observations through cancellation and return of the escrow. All five A145 scenarios require the native gateway stack and the simulator test control API. The four scenarios below also require payment in development mode. Only ABI v3 orders use `dev backdate-create`.
- `a145-stale-binding` builds the historical `epay_v1` 0.3.1 package from the sibling upstream-gateway tag `v0.5.0` and temporarily enables it on the trade account. Payment treats the missing order as an unavailable query. After the instruction TTL, the verification account recognizes the missing order twice and authorizes cancellation. Cleanup restores the newest published trade version with two approvals, including on failure.
- `a145-unpaid-before-t` loses one create and waits for payment to record a missing order. After instruction expiry plus 60 seconds, it checks that risk obtained two approvals before the channel unpaid deadline. The proof links the independent observations to the ledger posting and excludes a system-inferred close.
- `a145-late-payment` keeps the cashier link for a bound order. After approval it backdates the simulator query response by the creation-relative unpaid interval plus 120 seconds. Two closed-unpaid observations authorize cancellation. A subsequent cashier payment is linked to the forced-close approval, then closed by seller evidence and two reviewers with the original escrow posting intact.
- `a145-refusals` uses one order to check early submission (409), requester self-approval (403), approval after payment (409), and a fresh submission on the paid order (409). Risk uses its own WebAuthn credential enrolled at platform login. Its IAM role lacks approval permission, so the platform can return 403 before payment receives the assertion. The driver checks signature records, the merchant receipt, release balances, and the absence of a cancellation request.
- `k-query-transient` pauses the simulator for 60 seconds after a 2.00 EPay create. It checks the failed query audit, pending payment and intact instruction, then repeats the merchant create during the pause and pays through the original cashier after recovery. It verifies the merchant receipt and release balances. Both K scenarios require the native stack, trade and verification gateways, the simulator test control token, and payment at schema version 24 or later.
- `k-ledger-cancel-event` closes an unpaid 2.00 EPay order and uses `payment dev archive-work` before reconciliation authorizes cancellation. It requires one ledger cancellation event audit, no work-path verification, an archived unfinished work row, and the returned escrow. An authorization already visible at archive time makes the run inconclusive. This scenario also requires `AIPAY_ENVIRONMENT=development` for payment.
- `dispute-return` opens an unpaid 2.00 EPay V2 dispute, records both parties' evidence and archives the order work. Release to the recipient must return HTTP 200 with business code 409 and `DISPUTE_RULING_OUTCOME_NOT_ALLOWED`, create zero ruling requests and leave the ledger version unchanged. After simulator backdating and two approvals for return to the seller, the driver matches two closed-unpaid observations a full window apart to one ruling-linked cancellation authorization. It checks the return of Q without fees, the payment audit and resolved dispute views, V2 query status 0, a refused merchant close (code -1, payment only closes RESERVED escrow) that leaves the order cancelled, and zero notifications. Requires payment migration 000025, the native trade and verification gateways, simulator test control and `AIPAY_ENVIRONMENT=development` on payment. **Pending native run**.
- `dispute-return-paid` pays a 1.00 form-md5 order and disputes it before release. A return to the seller must produce HTTP 200 with business code 409 and `DISPUTE_RULING_OUTCOME_NOT_ALLOWED`, zero ruling requests, an unchanged ledger version and a DISPUTED order. Two approvers then sign the refund ruling. Two reviewers check the seller's evidence. After the objection window, the driver verifies independent refund authorization, one REFUNDED posting, seller available +Q, and unchanged merchant and fee balances. Requires payment migration 000025. **Pending native run**.
- `ledger-adjustment` posts a seller credit, downloads its evidence and reverses it. It checks rejected submissions, approval separation and rollback of an underfunded debit. Run it after seller and registry setup on the native development stack, with other balance-changing scenarios idle.
- `ledger-approvals-inbox` checks all three approval sources, enters ledger read-only mode, verifies four pending ledger request kinds, then exits and executes them. The USD policy advances one version at the same threshold. It requires the native development stack and the staff and approver registry setup. It can be rerun: each run uses a fresh scope, executes a leftover pending USD policy request of its own first (or stops before any write if it cannot), and picks carryover units not yet executed in the period. If a run fails or is killed inside the read-only episode, the failure cleanup or the next run exits the `dev_drill:inbox` episode through a two-person exit.
- main, duplicates, dispute, seller-offline, bot-notices, statement, archived-work and cancel create 2.00 CNY orders. This round's refund and late-payment scenarios use form-md5 checkout and 1.00 CNY per order. Refunds initiated by merchant V2, a dispute ruling or platform operations share the same seller evidence, two-person review, independent authorization and ledger settlement process. The report records each original order's actual channel.
- `manual-refund` verifies rejection of the first evidence version after release, approval of the second and a 404 from the seller listener for the platform review route. `manual-refund-failure` verifies that a pre-release failure authorization restores the original escrow and normal release follows. `late-payment` pays only after platform cancellation and closes the case after an active query and two signatures on the evidence. Run `refund-insufficient` separately. Its report records the required N and the merchant's available balance.
- For both EPay roles, the creation-relative interval T is the configured v3 timeout, or the v4 unpaid margin plus the rounded-up instruction TTL. The default 10-minute TTL and one-hour margin give T = 70 minutes. On v3 the driver backdates the simulator query or the payment anchors. On v4 the owners refuse to backdate order facts. The driver waits on the original order, records the threshold and polling deadline in the step report, and on restart waits only for the remaining time.
  - `cancel` runs two EPay orders sequentially. Each reaches `pay_before + unpaid_timeout_seconds + 120s` at about 72 minutes, or about 144 minutes for both before polling and settlement. Payment can poll at T and finish both observations during the 120-second slack. For merchant closes, the driver sets the simulator's per-order `api_fault=malformed` from one minute before T until the merchant close is recorded, then restores normal queries. The second order pays between the two independent observations. `k-ledger-cancel-event`, `dispute-return` and `dispute-paid-race` each use one such wait. `archived-work` also waits through the worker's archive backoff, which normally takes about 2½ hours and counts toward the age of its order.
  - `a144-not-found` waits until creation + T + 120 seconds, or the owner's unpaid deadline if later. `a145-unpaid-before-t` and `a145-refusals` wait for instruction expiry plus 60 seconds (about 11 minutes). `a145-late-payment` reaches that same instruction deadline, then waits for the unpaid deadline on the same order (about 72 minutes total before polling and review).
  - Allow another 20 minutes for payment polling and reconciliation retries after a v4 wait, and time for the configured observation window and subsequent reviews. `a145-stale-binding` pins the historical v3 trade package. `a145-never-sent`, `a144-not-sent` and the standalone form-md5 `late-payment` scenario have no EPay timeout wait.
- All four round 11 scenarios passed on the native process stack on 2026-11-24. See the [validation record](#2026-11-24-round-11-demo-validation). The seller scenario toggles the channel for that amount. The notification scenario binds the demo merchant group. The archive scenario waits through payment's actual retry backoff. Use `AIPAY_DEMO_ARCHIVE_WAIT=0s` to check immediately and resume later. The statement scenario prefers existing files. A new stack may have to wait until the next midnight in UTC+8. See [steps and evidence](demo.md#round-11-run-requirements).
- The 2026-11-22 dispute refund record covers the earlier automatic refund flow. Stack validation of the current manual refund scenarios is pending. The post-release scenario also registers a dispute through the platform. If registration fails, the report captures the state at failure. Rerunning the same scenario reuses the original order and signed material.
- `demo run SCENARIO -o FILE` updates the report after each step and retains the evidence and error on failure. A `.json` file gets JSON. Other filenames get Markdown. Both default scenario reports are still in `demo/reports/`.
- `demo run SCENARIO --rerun TAG [-o FILE]` starts fresh orders and writes `reports/SCENARIO.TAG.json` and `.md`. Reuse the tag to resume. Use 1–8 lowercase ASCII letters or digits. Supported scenarios are `main`, `cancel`, `late-payment`, `dispute`, `dispute-paid-release`, `dispute-paid-refund`, `refund-before-release`, `refund-after-release`, `dispute-refund-before-release`, `dispute-refund-after-release`, `manual-refund` and `manual-refund-failure`.
- After setup, `approval-visibility` checks an unsigned channel proposal against the unified inbox, approval detail and signing challenge. `channel-config-keys` checks refusal of an undeclared key and acceptance of the declared keys. Each uses its own channel ID and credential. `gateway-executions` reports read-only execution counts by operation, category and error code.
- In `demo setup iam`, administrator 1 invites a risk officer (`platform-risk`) and administrator 2 approves. The officer accepts the invitation and registers a personal WebAuthn credential. The officer submits risk policies and dispute rulings. New policies use a 20-second hold on the native stack and `AIPAY_DEMO_RISK_HOLD` on Kubernetes. Existing channels keep their approved policies. Operations staff register disputes and submit requests for channels, payment methods, pricing, plugins and verification accounts. Each approval payload is checked against the submitter's IAM user ID, then signed separately by two registered approvers.
- `demo setup seller` registers a separate seller in a private chat with `/start` and obtains the account ID with `/balance`. It looks up `iam_telegram_bindings.user_id` by account and Telegram user in a read-only IAM transaction. The driver writes six declarations to `demo/declarations/seller.json` and registers them with `iam sellers activate`. Administrator 1 then invites the same account and email. The seller accepts and binds TOTP. The report marks `verification_ref` and `declared_by` as demo values. Both `prepare` on a new stack and `demo-config` on an existing native stack generate a private `env/iam-sellers.env` using the IAM migration owner connection. Only the seller setup reads it.
- For a demo seller already registered in IAM, set `AIPAY_DEMO_SELLER_ACCOUNT_ID` and `AIPAY_DEMO_SELLER_EMAIL`. The driver uses `iam sellers list` to verify the account and email and retrieve the registered user ID. Sellers with an existing web profile can supply their own factors through private files specified by `AIPAY_DEMO_SELLER_PASSWORD_FILE` and, if TOTP is bound, `AIPAY_DEMO_SELLER_TOTP_FILE`. The reviewer must still supply the verified digest, reviewer and validity period for this seller in payment's `inputs/payment/seller-reviews.json` as described in the payment README.
- Browser clients connect directly to loopback HTTP. The platform, seller and merchant browsers each pin the original Host and HTTPS Origin. Each person has a separate `__Host-` Cookie. Before each portal write, the browser obtains the corresponding CSRF token and sends Origin, X-CSRF-Token and Idempotency-Key. The merchant binding page uses the CSRF token, enrollment ID and completion token in the HTML. The upstream cashier uses real HTTPS and verifies the stack CA.
- The business domain is merchant.aipay.test. The notification origin is `http://localhost:9082` and the path is /notify. Payment rejects loopback IP literals as registered origins. In development, notifier permits HTTP, loopback and the exact hostname localhost. The notifier sends `CONNECT localhost:9082` to the trusted demo proxy on port 3128. Older builds send the resolved loopback IP. The proxy accepts `localhost:9082` (case-insensitive), `127.0.0.1:9082` and `[::1]:9082`, and always dials `127.0.0.1:9082`. All listeners bind to IPv4 loopback. No DNS or hosts changes are required. Check that any custom proxy or allowlist permits this target.
- `duplicates` uses a temporary ledger pull replica on 9122. Two mTLS connections read the same owner-signed receipt. After the replica exits, check the original wallet posting and cursor contention logs. New datasets use duplicate-delivery for 7 micro-units. Older datasets replay the normal receipt and require a zero balance change. The stale control version sample uses `ledger-matches pause|resume` to switch only ledger's matches source. The original simulator order and signed stream persist. If a run fails before dispute registration, resuming the same scenario preserves observation order. To abandon the sample, run `stack ledger-matches resume` to restore normal pulling. `stack down` also stops the temporary replica.
- Run data is in `../.local/dev/native/demo/`. state.json contains each person's demo keys, counters, passwords, one-time material and step checkpoints. Keep it in the private local directory. The JSON and Markdown files with the same name under reports record results step by step. Reruns reuse the current setup or original order. notifications.json records notifications. After the Bot API deletes a message, messages.json clears its body and keeps the message ID. See the [demo checklist](demo.md) for missing service endpoints, funds sample limitations and evidence for each check.

### Buyer payments during an open dispute

Run these scenarios on the native process stack with both simulator gateways, simulator test controls, a funded demo seller and merchant V2 setup. Use payment migration 000026, reconciliation migration 000022 and a backend that renders the A147 dispute views and A148 credential-only approval assertions.

- `dispute-paid-release` opens a 2.00 unpaid dispute, approves return to the seller, then pays. It follows the fenced observation through the reported denial, verification and one merchant notification. Two approvals release the escrow after the risk hold. The merchant sees status 1.
- `dispute-paid-refund` pays a 1.00 form-md5 order with an open dispute and no ruling. It checks duplicate callbacks, rejects a return proposal and completes a pre-release manual refund through seller evidence, two reviews and a signed merchant refund query.
- `dispute-paid-race` requires deposits enabled. It backdates a 2.00 simulator order and **pauses ledger's reconciliation matches reader** while reconciliation authorizes cancellation and payment records the fence. It checks that release, refund and another return are all refused, resumes the reader within the signed authorization lifetime (five minutes locally), and follows the linked late payment through seller evidence and review to closure. The merchant sees status 0 and receives no payment notification.

### Risk extensions and amount-mismatch recovery

Run `stack demo run SCENARIO` on the native gateway stack after seller, channel and merchant V2 setup. Use payment migration 000029, reconciliation 000024, ledger 000021 and IAM 000022. These scenarios use a 2.00 CNY order on the shared EPay V1 simulator channel. Extension orders lock a two-person-approved policy with a 20-second hold and a 3,600-second extension cap. The driver then restores the shared channel terms for subsequent orders.

| Scenario | Checks |
| --- | --- |
| `risk-extension-platform` | Request a 600-second extension, check deferral past the original deadline and refuse self-approval. After two approvals, verify the merchant notice and release within three minutes of the extended deadline, with `effective_at` equal to that deadline. |
| `risk-extension-seller-rejected` | Bind seller TOTP to the request, reject it, and verify withdrawal and the seller notice. Check release within three minutes of the original deadline with `effective_at` equal to it. Refuse a repeat request and a grant for the merchant account scope. |
| `risk-extension-superseded` | Register a dispute with the merchant's order evidence. Verify the superseded hold stays on disputed escrow through the pre-release refund handoff. After the seller refunds, two reviewers approve and the objection window passes, check escrow and order are refunded. Allow up to 11 minutes for payment to record `moot`. |
| `mismatch-reverify` | Override the query amount, verify an open case on a stopped order, clear the override and follow two approvals through a fresh paid query, OrderPaid and independently authorized release. |
| `mismatch-refund` | Refund the observed 1.00 CNY after two approvals. Check the ledger occupation precedes the seller notice, reject 2.00 evidence, review 1.00 evidence twice and verify the seller receives Q while the merchant query stays unpaid. |
| `mismatch-refund-failed` | Obtain two approvals to judge the awaiting-seller refund failed and verify the original reservation, stopped unknown order and reopened case. |

Rerun the same command to resume. To start a fresh sample, remove that scenario's `finished/SCENARIO` and `step/SCENARIO/...` entries from `state.json` while the driver is stopped. The new run uses fresh order and command keys. Each mismatch override applies only to its order and changes the simulated query response. The cashier still collects the original order amount.

## Native seller deposits

Set up and migrate the stack as described above and obtain the seller account UUIDv7 actually created by the demo driver. For an existing native stack, keep its state, stop it and run `provision`, `build` and `migrate` in order with the original admin connection. The deposit phase defaults to off and is available only on the native process stack.

```sh
stack() { python3 dev/native/stack.py "$@"; }
stack down
stack refresh-market
stack deposits-on --seller-account-id "$SELLER_ACCOUNT_ID"
stack up
stack status
stack head
# Before publishing, follow demo.md to check the ledger rate at receipt time, the wallet account and all three baseline balances.
stack receipt add normal
stack receipt add normal
stack receipt replay normal
stack head
stack receipt add mismatch
stack receipt add unfinalized
```

- `deposits-on` generates `../.local/dev/native/deposits/` from the demo spec. On the first run you can pass `--spec FILE`. An existing dataset is reused for its original seller. Run `down` before switching phases. Run `deposits-on --seller-account-id "$SELLER_ACCOUNT_ID" --finalized 3` followed by `up` to continue verifying the sample awaiting finality. Run `deposits-off` followed by `up` to return to the normal phase. The stream head and database history are retained.
- The standalone generator command is `python3 -B dev/deposit_scenario.py --seller-account-id "$SELLER_ACCOUNT_ID" --out "$NEW_DIRECTORY"`. The default spec includes the block interval, latest/finalized heights and each transfer's key, block height, raw on-chain amount, optional receipt amount and replay target. You can supply an existing `address_id` (UUIDv7) and `deposit_address` together in the spec. By default, the generator derives them deterministically for each seller. See the [default spec](deposit_spec.json).
- The genesis block uses the generation time in whole Unix seconds. Each subsequent block advances by `block_seconds`, which defaults to 3 seconds. A receipt's `confirmed_at` is its block's UTC time. Restarts, rereads and changes to the finalized height reuse the persisted data, including fixed times from older versions. Only generating a new dataset sets a new start time.
- `scenario.json` is the producer input. It contains chain_id, address bindings, the wallet account, receipts indexed by key and replay_key. Each receipt lists the transaction hash, block-wide log index, decimal raw_amount, integer units, block height, block hash and UTC confirmation time. `chain.json` is the independent RPC input. It contains chain_id, finalized, ordered blocks and receipts indexed by transaction hash. Block headers, receipts and Transfer logs use EVM RPC fields and hexadecimal encoding. `bindings.json` supplies reconciliation with version and bindings with start and end block heights. `reconciliation.env` selects bsc-usdt-v1, an independent node and the development_allow screening policy.
- The stack runs `kaivo-devcollection serve`, `kaivo-devcollection receipt add|replay SCENARIO RECEIPT_KEY`, `kaivo-devcollection head` and `kaivo-devchain serve -dataset FILE [-listen IP:PORT] [-finalized HEIGHT]` in each process's private environment. devcollection uses the collection certificate and fixed collection-dev signing key at 127.0.0.1:9106. Only ledger and reconciliation can connect. devchain at 127.0.0.1:8545 serves read-only eth_chainId, eth_getBlockByNumber (second parameter false) and eth_getTransactionReceipt requests.
- Before the first deposit, open the corresponding collection_wallet and register a USDT/USD rate in ledger with `observed_at <= confirmed_at`. The driver checks this with a read-only query before sending a receipt. A transfer quarantined for a missing rate is terminal. Replaying it after adding a rate cannot post it. See [seller deposit validation](demo.md#seller-deposit-validation) for manual checks and how to repeat validation.

## Compose

You need Docker Compose with `env_file.format: raw` support (2.30+), BuildKit and an `AIPAY_MODULES_TOKEN` that can read private Go modules. The preparation script has the same OpenSSL, Go and sibling source requirements.

```sh
python3 dev/prepare.py
python3 dev/prepare.py --refresh-market
dc() { docker compose --env-file ../.local/dev/compose/stack.env -f dev/compose.yaml "$@"; }
dc up -d --build
dc ps -a
dc down
```

The two gateways, payment and reconciliation share the upstream-sim network namespace. Plugins access the simulator over loopback. upstream-sim publishes 9107 and 9108 to host loopback. The gateway image copies only the binary from the Rust build stage. The service owner images use local contracts from the sibling protobuf repository at build time. See the [upgrade steps](#upgrading-a-stack-from-before-ug-4) for existing volumes.

Run `python3 dev/prepare.py --refresh-market` again while the stack is running. Reconciliation loads the new market data automatically. Ledger periodically rereads the rate file in the mounted directory.

**Local validation is pending.** This round covered static Compose parsing and configuration cross-checks only. The new project name is `aipay-p2`. It has exclusive use of `../.local/dev/compose/` and separate named volumes so it does not take over users, volumes or keys from the old five-service stack. Before switching, stop any old stack or native process using the same host ports. A regular `down` preserves volumes. `down -v` deletes the database and queue volumes.

Each database-backed service starts after its own migration container exits successfully. In Docker, payment and reconciliation share the upstream-sim network namespace so the simulator is reachable at 127.0.0.1 as restricted by both pinned manifests. Inter-container gRPC still verifies named service identities. Mounts are separate for each identity. Backend, notifier, cashier and the existing OTLP Collector / Jaeger each have separate containers. Host ports are published only on loopback. The database and both Redis instances are on the private network. The Jaeger UI uses port 16686 and OTLP/gRPC uses port 4317. The default loopback addresses for the proxy and Bot API refer to their respective containers. Actual delivery and messaging require reachable test endpoints.

## Validation records

Run `GOWORK=off make check` first. Then follow the native steps to check migration exit codes for the service databases and collection_dev, along with process and stream readiness for the selected phase. Use `AIPAY_TEST_SIM_BINARY=../.local/dev/native/bin/upstream-sim python3 -B dev/native/test_stack.py -v` to recheck configuration generation, market data idempotency and process ownership separately. Payment validation also requires actual order and hold IDs, ledger sequence numbers, balances before and after, approvers and stream cursors. See the [demo checklist](demo.md).

### 2026-11-20 phase 2 demo validation

A full validation run used the native process stack on a macOS arm64 validation host.
- PostgreSQL 18 ran on a dedicated instance (55433), separate from integration tests. Those tests create roles with the same names, such as `iam_app`, which the stack refuses to take over.
- The Redis cache used DBs 0–5. These had to be cleared before rebuilding the stack because backend would otherwise treat old Telegram update_id values as replays.
- Service versions were protobuf v0.14.0 and each owner's workspace version on that date.

| Phase or scenario | Result |
| --- | --- |
| `demo setup` (IAM, registration, plugins, seller deposits, channels and verification, merchant bot) | Passed |
| `main` | Passed. Merchant +N, platform fees +F, seller escrow Q closed, Q=N+F. |
| `cancel` | Passed. The `未付` (unpaid) sample returned escrow after two observations. In `两次观察之间迟付` (late payment between observations), cancellation stopped. |
| `refund-before-release` | Passed |
| `refund-after-release` | Main flow passed. `余额不足样本` (insufficient balance sample) stopped at the known limitation. Merchant spending requires the withdrawal entry point planned for M5. |
| `dispute` | Passed. A v0.14.0 ruling triggered independent verification by reconciliation, then release. |
| `duplicates` | Passed. The same signed envelope posted only once. The stale control version authorization was quarantined, followed by `当前版本裁决收尾` (finish with a ruling on the current version). |

Operating notes
- Refresh market data (`refresh-market`) before each scenario. Quotes are valid for 10 minutes.
- IAM limits `/start` to 3 requests per Telegram user in 5 minutes, including setup and prior scenarios. The driver queues requests using its local record. After a refusal, it waits a full window and retries once. When running multiple scenarios in sequence, allow about 2 minutes between them.
- At the start of each scenario, the driver sends `/start` to refresh the merchant's Telegram session. IAM expires idle sessions after 30 minutes.
- IAM counts all TOTP checks, including successful ones, toward a limit of 5 per account in 5 minutes. The driver uses at most 4 per window.
- Seller review data is in `inputs/payment/seller-reviews.json`. The `开发卖方审核资料` (development seller review data) step of `demo setup seller` generates a digest from the account, user and email registered in IAM. It writes a record under `kaivo-demo-development` for the pinned registration lifetime (7 days by default) on both native and K8s stacks. Payment rereads the file for each check.

### 2026-11-24 round 11 demo validation

On the same validation host and native process stack, the existing setup was upgraded to protobuf v0.15.1 and each owner's workspace version on that date. Migrations ran before the services and `demo serve` were restarted. Provisioning was not repeated.

| Scenario | Result |
| --- | --- |
| `main` | Passed |
| `seller-offline` | Passed. New orders were rejected while the channel was offline. An order paid before it went offline released normally, and `上线后新单` (new order after going online) succeeded. `seller_online_version` increased by one and `control_version` stayed the same. |
| `bot-notices` | Passed. The private chat and bound group each received `已收款` (payment received) and `资金已可用` (funds available) once. A delivery record exists for the review result from setup. |
| `statement` | Passed. The private chat received a zip after daily close at midnight UTC+8. The manifest signature verified with ledger's statement public key. The SHA-256 digests of all three files matched, and the contents matched 4 journal lines row by row. Group commands directed users to private chat. |
| `archived-work` | Passed. The order task was archived after 11 attempts. Operations staff reauthenticated, entered a reason and restored it. Both the audit and the worker reclaim were recorded. This took about 2 hours 26 minutes. |
| `cancel` | Passed. The driver now waits for the `迟付` (late payment) order to release and checks seller −Q, merchant +N and fees +F against that order's baseline. |
| `refund-before-release` | Passed |
| `refund-after-release` | Main flow passed. `余额不足样本` still stopped at the known limitation pending M5. |
| `dispute` | Passed |
| `duplicates` | Passed |
| `dispute-refund-before-release`, `dispute-refund-after-release` | Passed on 2026-11-22. Neither was rerun this round. |

The following issues found during the run have been fixed in the driver.
- During consecutive scenarios, the merchant's `/start` requests exceeded IAM's registration limit of 3 per user in 5 minutes and were rejected. The driver now queues requests per sender and prints the expected wait when the limit is reached.
- The `迟付` order in `cancel` previously ended the scenario during the risk hold. Automatic release then fell inside the next scenario's balance measurement. The driver now waits for the late payment to release. Before recording `余额基线` (balance baseline) for each escrow sample, it also waits for the seller's and merchant's in-flight holds to reach zero. After 2 minutes with outstanding holds, it stops and lists the remaining orders.
- The merchant bot's `/orders` sorts by order ID ascending, with 20 orders per page. Once the demo merchant had more than 20 orders, new orders no longer appeared on the first page. The driver now looks up the order ID by merchant order number with a read-only payment query and checks the bot view with `/order`.

## Local Telegram bots

The stack requires the backend that verifies each bot with `getMe` and monitors its own webhook. Run the mock with `python3 -B dev/native/stack.py demo serve` for the native stack. Both mock tokens share the Bot API listener on port 9081. Its `getWebhookInfo` returns each bot's configured URL and the required `message`, `callback_query` and `chat_member` updates.

| Backend setting | Merchant | Upstream |
| --- | --- | --- |
| Enable | `AIPAY_TELEGRAM_ENABLED` | `AIPAY_TELEGRAM_UPSTREAM_ENABLED` |
| Token file | `AIPAY_TELEGRAM_BOT_TOKEN_FILE`, from `inputs/backend/bot-token` | `AIPAY_TELEGRAM_UPSTREAM_BOT_TOKEN_FILE`, from `inputs/backend/upstream-bot-token` |
| Webhook secret | `AIPAY_TELEGRAM_WEBHOOK_SECRET` | `AIPAY_TELEGRAM_UPSTREAM_WEBHOOK_SECRET` |
| Webhook URL | `AIPAY_TELEGRAM_WEBHOOK_URL` | `AIPAY_TELEGRAM_UPSTREAM_WEBHOOK_URL` |
| Webhook path | `AIPAY_TELEGRAM_WEBHOOK_PATH`, default `/telegram/webhook` | `AIPAY_TELEGRAM_UPSTREAM_WEBHOOK_PATH`, default `/telegram/upstream/webhook` |

Native and Compose prepare enable backend managed mode with a 32-byte private local key and keep the env identities for bootstrap. See [managed Telegram scenarios](demo.md#native-managed-telegram-scenarios) for import, restart and recovery. Both stacks generate mock identities with IDs 10001 and 10002, distinct webhook secrets and URLs under `https://merchant.aipay.test`. Upgrade prepared settings with native `demo-config` or Compose `dev/prepare.py --demo-config`. Existing tokens and secrets are reused. Payment enables `AIPAY_PAYMENT_SELLER_NOTICES_ENABLED` and `AIPAY_PAYMENT_REFUND_NOTICES_ENABLED`. The five-minute `AIPAY_PAYMENT_SELLER_LOW_INVENTORY_NOTICE_INTERVAL` is payment's minimum, allowing another shortfall sample after a short wait.

In `demo/messages.json`, message IDs are one-based positions shared by all bots, including deleted messages. New records include a numeric `bot_id`. The `bot` field keeps the names `merchant` and `upstream` for the configured bots and uses the decimal ID for additional bots. Records without a name belong to the merchant bot.

When the driver and fixture share a state directory, use `d.addBot(id, username, firstName)`, `d.rotateBotToken(id)` and `d.removeBot(id)` to manage additional identities. Add and rotate return a random token for the scenario to pass to the backend. The fixture reloads the private `bot-registry.json` on lookup. Each bot keeps its own update counter. Use `d.postBotUpdate(botID, updateID, payload)` to replay an update or send the same ID to different bots. Delivery sends the registered path, query and secret to the local backend with the registered Host header.

`setWebhook` and `deleteWebhook` persist each bot's settings in owner-only files. Configured bots use their original webhook settings until the first change. Use `d.webhookCalls()` to assert the bot, method, requested URL, drop flag and presence of a secret. The history redacts URLs containing the supplied token or secret. Keep the registry and private webhook settings out of reports.

Set faults with `d.setWebhookFault(bot, fault)` and clear them with `d.clearWebhookFault(bot)`. The fixture reads `bot-faults.json` per request, for example `{"upstream":{"drop_chat_member":true},"20001":{"blocked_chats":[42]}}`. Webhook and identity faults are `wrong_url`, `drop_chat_member`, `setwebhook_fails`, `username` and `banned`. Send faults are `blocked_chats`, `unknown_chats`, `rate_limited` (optional `retry_after` in seconds, default 1), `timeout` (records the send) and `server_error` (rejects the send). The local monitor interval is two seconds.

For `serve-k8s`, mount the optional upstream mock token with `AIPAY_TELEGRAM_UPSTREAM_BOT_TOKEN_FILE`. Its URL defaults to `https://merchant.aipay.test/telegram/upstream/webhook`. The loopback control port uses the fixture's mounted tokens. The driver reads the upstream webhook secret through the backend Deployment's Secret reference when enabled. Merchant-only configurations and the Unix configuration socket remain supported. Scenario commands and evidence are described in the [demo guide](demo.md#merchant-and-upstream-telegram-scenarios).
