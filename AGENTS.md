# Kaivo microservice runtime

- Provide shared configuration, mTLS/gRPC and task lifecycle management, tracing, connection and migration tools, and security functions for business signatures, signed events, method authorization and approval verification. Services own their business models, databases and user identities. Authorization rules come from method policies in the protobuf contracts.
- Use official grpc-go with mTLS by default. Under A129, K8s requires explicit configuration for plaintext gRPC with projected ServiceAccount tokens. Only standard health probes may use plaintext without authentication.
- The server authorization interceptor checks the caller and IAM assertion against the protobuf method policy. It denies methods without a policy by default. Services receive the result in a read-only context and must enforce it. Service certificate reloads and short-lived database and Redis credential refreshes must work without a restart. Production configuration rejects long-lived static passwords. M0 implements the interceptor and certificate reloads. Short-lived credential refresh is planned for M6 with the cloud platform.
- Each service wires its dependencies explicitly and owns its database and migrations. Avoid a global ServiceContext, an all-purpose Store or implicit registration.
- Use Redis + Asynq for asynchronous queues. The shared queue adapter manages connections, lifecycle and observability. Each service owns its task handlers, outbox and business idempotency, and registers its tasks explicitly.
- Keep connection strings, private keys, tokens and request bodies out of logs and error responses. Use safe messages for external errors.
- Publish versioned releases of the shared library. Keep released versions immutable. Never commit a Go replace directive with an absolute local path.
- Run make fmt check after code changes. For changes involving storage or actual communication, run integration tests with isolated dependencies and real TLS.
- Keep documentation short. Distinguish working infrastructure from business features still to be implemented. Obtain authorization before committing or pushing.
- Follow Conventional Commits. Include AI-Context, Decisions, Validation and Follow-up in the commit body.
