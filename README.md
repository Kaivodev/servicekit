# Kaivo microservice runtime

`github.com/Kaivodev/servicekit` provides the runtime shared by private services and uses official grpc-go. Service repositories own business logic, user authentication, RBAC, financial models, business schemas and migrations. Helpers for signed events and spent assertions operate only on tables supplied by the service.

- `config` validates `AIPAY_*` settings in one place. Servers require PostgreSQL, transport identity settings and an explicit caller allowlist. Redis caching is optional. In `production`, both cache and queue Redis URLs must use `rediss://`. `config.ParseEnvironment` accepts only `development`, `test` and `production` for `AIPAY_ENVIRONMENT`. An unset value defaults to `production`. Other values, including the retired `staging`, prevent startup. `IsDevelopment()` is true only in `development`. `IsDevelopmentOrTest()` is true in both `development` and `test`.
- `mtls` / `rpc` provide TLS 1.3, mutual certificate chain verification, DNS checks and binding to a `spiffe://<trust-domain>/service/<name>` identity. They support connection reuse, unary timeouts, cancellation, message size limits, correlation IDs and access logs.
- `postgres` / `redis` provide connection pools and bounded shutdown, with checks for schema version, dirty state and service ownership.
- `migration` explicitly runs a service's embedded migrations. A database-level lock serializes ownership checks and migrations. Existing migration history must have an owner and belong to the same service.
- `queue` provides explicit Asynq producers and workers on dedicated Redis, with retry policies, readiness checks and bounded draining. The service supplies the handler and outbox.
- `cli` provides `serve`, `version`, `healthcheck` and `migrate up|down|version`. `down` rolls back only the latest migration and can delete data.
- `authz` enforces per-method authorization on the server. `LoadPolicies(eventsv1.File_….Services().ByName(…), …)` reads `(aipay.authz.v1.policy)` from the generated SDK service descriptor. Startup fails if any method lacks a valid policy. The interceptor matches caller rules against the transport-verified service identity. When required, it verifies the IAM assertion using compact JWS ES256 and the public key selected by `kid` from the service's configured JWKS registry. Checks cover the issuer, 60-second lifetime, audience and permissions. When MFA is required, `amr` must include `mfa` and `auth_time` must meet the time limit. For single-use methods, `ReplayGuard` records `jti` before the handler runs. A PostgreSQL implementation is available. `acting_scope` follows the account model strictly (`platform`, `account`, `business`, `application`). It rejects missing required IDs, unknown types, organization IDs on personal accounts, unexpected members and merchant applications outside application scope. The handler receives a read-only `authz.Call`. `Account()` returns the verified funds account. Account-level operations such as balance, address book and withdrawal use `RequireScope(authz.ScopeAccount)` so a business or application role cannot gain access to funds through the same account. The interceptor removes the raw assertion from metadata and logs only a stable reason for a denial. An unset `rpc.ServerOptions.Authorizer` denies every method except health checks.
- `signing` signs business data using ECDSA P-256, SHA-256 and DER. Production uses non-exportable keys through `KMSKey` and verifies each signature locally. `signing.Open` provides an in-memory signer only under `AIPAY_ENVIRONMENT=development`. An unset environment uses production rules. `PublicKeys` reads JWKS and rejects files containing private key members.
- `eventstream` handles signed events. In one transaction, the producer's sequencer locks the stream head, assigns consecutive numbers in outbox order, links each event with `prev_digest`, signs the events and writes the batch. `Reader` exposes `ListEvents`/`GetStreamHead` only to receivers listed for the stream. The receiver's `Puller` checks sequence numbers, chain continuity, payload digests, signatures and known types. It writes verified envelopes to the inbox and updates the cursor in one transaction. On any failure it saves the verified prefix and stops the stream. `CheckHead` also stops the stream if the producer's history rolls back or forks. `Inbox` records each processing result once in the business transaction. The service supplies the table names. Columns follow the shared database design template.
- `marketdata` collects market data under A134. It schedules four public sources by domain (OKX, Binance, Coinbase and Kraken), filters the top 20 listings, computes an exact median, enforces a minimum sample count, retries within the same minute and records raw response digests and metrics. It samples CNY/USDT every minute and USDT/USD every 5 minutes. The package has no database access. Each service implements `Sink` to write results to its own market data tables and decides when to quote, release funds or register a rate.
- `egressproxy` and `cmd/egress-proxy` provide one egress proxy per namespace. The proxy accepts CONNECT only to allowlisted hosts on port 443 and resolves only IPv4. It rejects a host if any result is private, loopback, link-local or reserved, and connects directly to the checked IP. It passes TLS through and emits only JSON connection logs. `AIPAY_EGRESS_PROXY_TEST_ONLY_ALLOW_CIDRS` takes effect only in `development`.
- `approval` computes the approval digest `SHA-256("AIPAY-APPROVAL-V1" || canonicalRequest)` and verifies WebAuthn assertions. Checks cover `webauthn.get`, `challenge`, origin, RP ID, UP/UV flags, signature counter, COSE ES256 public key, expiration, self-approval and duplicate approvers. A synced passkey whose counter is always 0 is accepted while the recorded counter is also 0. Once nonzero, the counter must strictly increase. A return to 0 counts as a rollback.

The contracts come from a pinned version of `github.com/Kaivodev/protobuf`. Method policies use the generated `aipay.authz.v1` option type directly. Loading fails if a newer contract has a policy field the library cannot enforce. The event envelope is `aipay.events.v1.SignedEvent`. `eventstream.Reader` implements `EventStreamServiceServer` directly and reads the caller from the authorization context. `Puller` uses the generated client directly. The approval assertion is `aipay.approval.v1.WebAuthnAssertion`. Signed event and approval tests use the SDK's `testvectors`. `authz/authztest` builds services with method policies only for this library's tests.

Since `v0.6.0`, `authz.Claims` supports `CommandSHA256`, `SessionID` and `WebEntry`. The verified `Assertion` exposes read-only methods of the same names. The command digest is a 64-character lowercase hexadecimal SHA-256 value. The session ID is a canonical lowercase UUIDv7. The entry point is `authz.WebEntryPlatformAdmin` or `authz.WebEntryUpstreamPortal`. Older assertions may omit these claims, in which case the accessors return empty values. Both issuer and receiver reject explicitly empty values, nulls, incorrect types and unknown entry points. Unknown entries never default to the admin portal.

In v0.14.0, IAM can include `telegram_bot` when `amr` contains `telegram` and `web_entry` is absent. If present, the claim must be `"merchant"` or `"upstream"`. `Assertion.TelegramBot()` returns the verified value or an empty string when omitted. `UpstreamBot()` identifies the seller bot. `MerchantBot()` also recognizes legacy Telegram assertions that omit the claim. Merchant-side owners call `call.DenyUpstreamBot()` or `authz.DenyUpstreamBot(a)` and map `authz.ErrUpstreamBotAssertion` to `PermissionDenied`. The guard returns nil for calls without an assertion.

Services must require these claims as appropriate for each method, recompute the full command digest and check the entry point, authentication method, scope and resource ownership. `RequestFingerprint()` cannot substitute for the command digest. The library does not read the session database, provide immediate revocation, encode collection requests or change MFA_RECENT/SINGLE_USE policies. Local issuance and real mTLS tests cover the shared library only. They do not verify platform login or collection workflows.

The composition root explicitly constructs resources and registers business RPCs. The framework does not discover business handlers automatically. The private services currently register only standard gRPC Health. An empty service name reports readiness of the process and its dependencies. An unknown business service returns `NOT_FOUND`. Caller identity authenticates the service only. Handlers must still check user permissions and resource scope.

Readiness checks cover database connectivity, the schema and any configured Redis instance. On SIGINT/SIGTERM the server marks itself unready, drains RPCs and closes connection pools. It forces an exit with failure at the deadline. Defaults are 5 seconds for unary calls, 1 MiB per message and 15 seconds for shutdown. The caller controls the total duration of streaming RPCs. Business streams must propagate and honor the context. A health Watch may be long-lived. The client has no automatic application-level retries. Services must account for idempotency when retrying.

## Transport and caller identity

Native and Compose deployments default to mutual TLS 1.3. K8s explicitly selects plaintext gRPC. Each Pod uses a ServiceAccount with the same name and projects one token file per target service with `audience: kaivo:<target-service>` and `expirationSeconds: 600`. See [architecture decision A129](https://github.com/Kaivodev/docs/blob/main/plan/decisions.md).

| Configuration key | Usage |
| --- | --- |
| `AIPAY_RPC_TRANSPORT` | Defaults to `mtls`. Set to `plaintext` for K8s. |
| `AIPAY_TLS_CA_FILE`, `AIPAY_TLS_CERT_FILE`, `AIPAY_TLS_KEY_FILE` | Required for mTLS. Used to verify the certificate chain, target hostname and SPIFFE service identity. |
| `AIPAY_RPC_TOKEN_DIR` | Required for service processes using plaintext. A call to target X reads file X from this directory. |
| `AIPAY_RPC_TOKEN_JWKS_FILE` | Required for plaintext servers. Mount the public key set of the cluster's ServiceAccount issuer. |
| `AIPAY_RPC_TOKEN_ISSUER` | Required for plaintext servers. Must match the token's `iss` exactly. |
| `AIPAY_RPC_SERVICE_NAMESPACES` | Required for service processes using plaintext, for example `iam=kaivo-business,ledger=kaivo-ledger`. Each key is the service name, which matches the ServiceAccount name. |

Startup fails if mTLS identity material and token settings are mixed. The composition root calls `rpc.LoadTransport(cfg, service)` and passes the returned transport to `rpc.NewServer`, `rpc.Connect` and `authz.Options.Peer`. Client-only processes can use `rpc.LoadClientTransport(service, os.Getenv)` with only client settings. Add `transport.Check` to readiness checks and start `transport.Watch(ctx, cfg.TLS.ReloadInterval, log)` with the process. Plaintext servers check that the token directory is readable and the JWKS is usable. If rotation fails, they retain the last valid public keys and report unready.

On each unary call or new stream, the client reuses its cache if the file's modification time, size and identity match. A missing or empty file aborts the call. Before method authorization, the server verifies `x-kaivo-service-token`. It accepts only three-part RS256 or ES256 tokens signed with the key selected by `kid`. In addition to the issuer, it checks the following claims.

- `aud` must be a string or an array of strings and contain the exact value `kaivo:<this-service>`.
- `exp`, `nbf` and `iat` are all required. The allowed clock skew is 30 seconds.
- `sub` must be `system:serviceaccount:<namespace>:<service-name>`. If the `kubernetes.io` claim is present, its `namespace` and `serviceaccount.name` must match the subject. The namespace must match the one registered for the service.

After verification, the server removes the token from metadata. The listener checks `AIPAY_RPC_ALLOWED_PEERS`. The protobuf method policy, IAM assertion and event stream receiver ACL then use the same verified service name. In plaintext mode, `grpc.health.v1.Health` is token-exempt so the native kubelet gRPC probe can use the service port directly. An empty service name reports readiness. The `healthcheck` subcommand uses the same path.

On a plaintext network, packet capture can expose business data, IAM assertions and service tokens. A token holder can replay it against the same target while it is valid. Set NetworkPolicy according to which services call each other, use short-lived audience-bound tokens and restrict node access.

## Usage and verification

Native, Compose and Kubernetes run separate trade and verification gateways with Rust ABI v3 plugins. Native defaults to mTLS. With `stack transport plaintext`, both gateways authenticate gRPC calls using short-lived service tokens. Kubernetes requires both gateway addresses in the payment and reconciliation ConfigMaps. See [Kubernetes setup](dev/README.md#kubernetes-gateway-overlay) and [Demo prerequisites](dev/demo.md).

Pin a released version in production. Each service provides sample settings in its own `.env.example`. The read-only CI token `AIPAY_MODULES_TOKEN` needs access to observability, protobuf and the servicekit release pinned by dev/tools. Local builds can also use Git credentials.

```sh
make fmt check build
# Run only against isolated test instances
AIPAY_TEST_DATABASE_URL=... AIPAY_TEST_REDIS_URL=... make test-integration
# Test all five sibling services as real processes. The script creates and destroys only its own temporary database instance.
python3 script/test-workspace.py --workspace .. --postgres-bin /path/to/postgresql/bin
```

Tests over real TCP cover TLS, service allowlists, incorrect CAs and hostnames, missing client certificates, plaintext rejection, correlation IDs, health Watch, dependency failures, message limits, cancellation, graceful draining and forced exit at the deadline. Storage tests cover migration locks, ownership, rollback, dirty state, schema version and shutdown deadlines. The workspace script also starts five real services and checks invalid configuration, dependency outages, recovery, logs and SIGTERM.

Development certificates are for local use and default to 7 days. The output directory must not already exist. Certificates and private keys use mode 0600.

```sh
mkdir -p ../.local
go run ./cmd/devcert --out ../.local/certs
```

Deploy each service with its certificate, private key and CA trust chain. Never distribute the development CA private key. The composition root enables hot reload with `material.Watch(ctx, cfg.TLS.ReloadInterval, log)` (`AIPAY_TLS_RELOAD_INTERVAL`, default 30 seconds). When files change, it atomically replaces the material if the service identity matches, the chain is trusted and all previous key usages are still present. New handshakes use the new certificate and trust chain. Established connections keep their original identity until the server sends GOAWAY after `AIPAY_RPC_MAX_CONNECTION_AGE` (default 54 minutes, maximum 1 hour). Calls in progress have `AIPAY_RPC_MAX_CONNECTION_AGE_GRACE` (default 30 seconds) to finish before the client performs a new handshake. grpc-go adds ±10% jitter to the age. With the defaults, each connection stays within 1 hour including grace. Long-lived streams such as health Watch also end then and callers must reopen them. Invalid or partially written files leave the current material in place. Add `material.Check` to readiness checks to report unready when a certificate expires. The library does not issue certificates, check revocation or discover services. In production, use private networking, a firewall and a minimal caller allowlist for listeners. Give each process its own log directory and keep sensitive values out of free-text logs.

## Tracing and tasks

At startup, the service creates an observability/tracing Runtime. `rpc.ServerOptions.TracerProvider` / `ClientOptions.TracerProvider` explicitly inject the official otelgrpc StatsHandler. mTLS authenticates the peer service before accepting W3C context. The trace ID is for correlation only. See [observability](https://github.com/Kaivodev/observability#追踪配置与兼容性) for configuration and sampling conventions. The private services use the runtime and gRPC spans. Backend also uses root spans for public requests. Business RPCs are not yet registered.

Call `queue.Load(service, os.Getenv)` only in a service entry point that owns tasks. `AIPAY_QUEUE_REDIS_URL` must point to a separate persistent Redis instance. An evicting cache cannot serve as the queue. Loading validates the queue URL against the production TLS requirements under `config` above. The other suffixes default to `NAME=aipay.<service>`, `CONCURRENCY=10`, `POOL_SIZE=20`, `REDIS_TIMEOUT=3s`, `TASK_TIMEOUT=5m`, `MAX_RETRY=10`, `MAX_PAYLOAD_BYTES=1048576` and `SHUTDOWN_TIMEOUT=15s`.

Create `queue.NewProducer(ctx, cfg, provider, accessLog)` and `queue.NewWorker(ctx, cfg, provider, accessLog, runtimeLog, handler)` explicitly. Tasks require explicit registration. The producer uses a fixed queue and accepts per-task overrides for timeout/retry/TaskID. Asynq stores timeouts in seconds. Configuration and overrides must use positive whole seconds so truncation cannot produce an invalid timeout. Pass `WorkerOptions{RetryDelay: ownerRetryPolicy}` for a custom policy. The default is Asynq exponential backoff. Start dependencies before running the worker. The service can include `Check(ctx)` in readiness checks. At shutdown, stop accepting tasks, drain running tasks and release Redis after they finish. At the deadline, `Run` returns `ErrShutdownTimeout` and cancels tasks. `Done()` closes when framework cleanup finishes. Keep shared Redis connections open while Asynq uses them. Use `Close()` only to clean up an instance that has not run. Task handlers must honor the context. After a forced stop or crash, lease recovery can run a task again.

A successful enqueue means the task was accepted. Record the business change and write `asynqobs.Message` to the outbox in the service's transaction, then dispatch after commit. Use a database unique key for idempotent consumption. TaskID/Unique does not guarantee business transaction idempotency. The private services currently have no simulated payment or authentication tasks and do not start business workers.

```sh
# Use isolated temporary native dependencies. Add --workspace for development if needed.
python3 script/test-tracing.py --postgres-bin /path/to/postgresql/bin
# Also verify the Collector and query Jaeger. Supply both binaries.
python3 script/test-tracing.py --collector /path/to/otelcol-contrib --jaeger /path/to/jaeger
```

Integration tests use dedicated temporary schemas and queues and test-only RPCs. They follow HTTP → mTLS RPC → PostgreSQL outbox → Asynq retry → downstream RPC/HTTP and check trace and span parentage, resources, logs and database idempotency. They also test panics, timeouts, SkipRetry/RevokeTask, unknown tasks, instance recreation, separate OS process restarts and graceful and forced draining. Restart tests send SIGTERM and wait for exit. They do not cover SIGKILL, power loss or lease recovery, or establish that a real business outbox or production deployment is in place.

## Metrics

The composition root passes the same OTel `metric.MeterProvider` explicitly to each component. With nil, components emit no metrics and the sampler makes no database queries. The service creates and shuts down the provider. This version uses observability v0.3.0. Metrics environment variables are not yet wired into `config.Config`.

| Instrumentation point | OTel instrument | Attributes |
| --- | --- | --- |
| `rpc.ServerOptions.MeterProvider` | `kaivo.service.ready` | None |
| Registered readiness check | `kaivo.service.dependency.ready` | `dependency` |
| Unary server calls and stream completion | `kaivo.rpc.server.duration`, `kaivo.rpc.server.streams` | `rpc_service`, `rpc_method`, `grpc_code` |
| In-flight RPCs | `kaivo.rpc.server.active` | `rpc_service` |
| Server authorization interceptor, including default denials | `kaivo.authz.denied` | `rpc_service`, `rpc_method`, `peer_service`, `reason` |
| `rpc.ClientOptions.MeterProvider` | `kaivo.rpc.client.duration` | `rpc_service`, `rpc_method`, `grpc_code` |
| `postgres.ObservePool(mp, "primary", pool)` | `kaivo.db.pool.connections` | `pool`, `state` |
| `Stat()` on the same pool | `kaivo.db.pool.max_connections`, `kaivo.db.pool.acquires`, `kaivo.db.pool.empty_acquires`, `kaivo.db.pool.empty_acquire.wait`, `kaivo.db.pool.canceled_acquires` | `pool` |
| `MeterProvider` and `TaskTypes` in `queue.ProducerOptions` and `queue.WorkerOptions` | `kaivo.queue.enqueued`, `kaivo.queue.task.duration` | `queue`, `task_type`, `result` |
| The worker's Inspector | `kaivo.queue.tasks`, `kaivo.queue.latency` | `queue` and `state` for the first instrument, `queue` for the second |
| `puller.ObserveLag(mp)` | `kaivo.eventstream.lag.events` | `stream` |
| `eventstream.RegisterReceiverSamples(s, db, tables, stream)` | `kaivo.eventstream.stopped`, `kaivo.eventstream.inbox.pending`, `kaivo.eventstream.inbox.oldest_pending` | `stream` |
| `eventstream.RegisterOutboxSamples(s, db, outbox)` | `kaivo.outbox.pending`, `kaivo.outbox.oldest_pending` | `outbox` |
| `telemetry.NewSampler(mp, telemetry.Options{Log: runtimeLog})` | `kaivo.metrics.sample.failures` | `sampler` |

RPC durations are in seconds. Status codes use gRPC names. RPC and authorization metrics exclude the health service. The server limits method labels to registered methods. The client validates the full method path format. Unrecognized methods use `other` for both method labels. Stream counts use registered descriptors. Unknown methods that grpc-go rejects directly count toward `other/other` duration. Task types use fixed values registered by the service. Other types use `other`. Pool names are lowercase identifiers of at most 32 characters and must start with a letter.

Create one sampler per process. Register each stream, outbox and business instrument before starting `go s.Run(ctx)` with the service. Register business metrics with `RegisterInt64` or `RegisterSeconds`, returning `[]telemetry.Point[int64]` or `[]telemetry.Point[float64]` respectively. Sampler names, attribute keys and each segment of a dot-separated instrument name must match `[a-z][a-z0-9_]*`. Each point supplies all registered attribute keys. Use only fixed enumerations or deployment settings for values. Queries use the supplied context. By default, sampling starts immediately and repeats every 30 seconds with a 5-second timeout. Adjust these with `Options.Interval` and `Timeout`. Exports read the cache. A failed query removes its stale value and increments the failure count.

Register each active stream and outbox once. Call `CheckHead` as part of the existing stream head check schedule. Lag becomes available after the first successful check. Before closing a pool or replacing a puller, call the unregister function returned by `ObservePool` or `ObserveLag`, respectively. Stop the sampler before closing its database.

## v0.14.0

- Added the optional `telegram_bot` assertion claim and owner helpers for distinguishing the merchant and upstream bots.

## v0.8.0 (unreleased)

- Added plaintext gRPC, offline signature verification for projected ServiceAccount tokens, JWKS hot reload and anonymous health probes on the same port. The native stack can use a local issuer to test this authentication path.
- The transport parameter for `rpc.NewServer` and `rpc.Connect` changed from `*mtls.Material` to `rpc.Transport`. Existing calls that pass `material` directly remain source-compatible. mTLS is still the default.

## v0.7.0

- Incorporated command digest support from v0.6.0, including the optional `CommandSHA256`, `SessionID` and `WebEntry` claims and their format checks.
- Added optional metrics for gRPC, connection pools, Asynq and signed event streams, a business metrics sampler, and native telemetry and logging switches. Existing constructor calls, authorization, readiness and draining behavior remain compatible. Existing otelgrpc tracing explicitly uses a no-op metrics provider.

## Naming and compatibility

The project name is **Kaivo** and the GitHub organization is **Kaivodev**. The Go module moved to `github.com/Kaivodev/servicekit`. Set `GOPRIVATE` to `github.com/Kaivodev/*` with the same capitalization. Protocol and signature identifiers and existing configuration keys retain their values for compatibility. The rename preserves ledger history and protocol semantics. See the [naming conventions](https://github.com/Kaivodev/docs/blob/main/design/naming.md) for scope and migration rules.
