# Internal-only infrastructure candidate
Five services represent three isolated PostgreSQL domains, Keycloak and RabbitMQ. No host ports, no external network, no auto-pull. Requires verified image digests, non-reused strong local credentials, Docker/Compose and a later controlled startup check. Never use start-dev in production. Apps are not built into images yet. SeaweedFS S3 service is a separate pending adapter/credential configuration; not included as an insecure default. No migrations applied, no RLS/role security claim.

Before any future Compose invocation, export isolated variables and run `python3 scripts/dev/check_compose_inputs.py`. This checks input shape only, not actual image trust or secret entropy.
