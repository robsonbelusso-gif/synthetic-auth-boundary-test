# Synthetic Auth and REST boundary fixture

This is an experimental, fictional test package for verifying a local, ephemeral PostgreSQL / GoTrue / PostgREST authentication and row-level access boundary. It contains no application schema, real identities, records, secrets, or external service configuration.

**Disabled by design.** This package does not authorize execution. The workflow template is intentionally outside the live workflow path and contains invalid destination and isolation sentinels. It must undergo independent security and execution review before an isolated, expressly authorized manual run. It has only been checked statically, not executed against a live service.

## Scope

- Three Linux AMD64 images are selected by immutable manifest digests in images.lock.json. The PostgreSQL patch version differs from the full upstream self-hosted stack. Exact startup compatibility, image configuration and grants remain to be verified.
- Runtime configuration, if authorized, generates disposable fixture-only credentials inside a private temporary directory. No external keys, persistent credentials, cache, artifacts, deployment or unrestricted network access are required.
- Stopped containers must pass an inspection of intended images, ports, mounts, network, env and process configuration before startup. The network is internal and HTTP binds are explicit loopback. Packet-level host/DNS/egress isolation must be independently verified before enabling; bridge configuration alone is not proof.
- The fixture SQL defines a minimal synthetic owner-only table and limited live-session helper. The direct HTTP harness is intended to verify real local Auth identities, isolation, anonymous denial, editable metadata after reauthentication, and revocation before token expiry. It does not test an API gateway or any external application.
- Only fixed aggregate PASS/fail labels may be reported. Test credentials, raw HTTP responses, database logs and detailed runtime inspection are not logged publicly.

## Cleanup and operation

A verified local Docker context and daemon identity, empty container/volume baseline, and exact network inventory are required before creating resources. Container and network removal uses recorded immutable IDs, verified against complete inventories and labels. Docker volumes lack an immutable ID; the fixture requires a uniquely created local named volume with recorded full identity (name/driver/scope/options/labels/creation time/mountpoint), verifies it again and refuses removal on unknown or partial state. No wildcard removal or pruning. Cleanup commands have individual timeouts and compare final inventories. Hard interruption can prevent cleanup; no teardown claim is warranted without verified results.

An approved actual run must use a standard public GitHub-hosted Linux runner, no cache/artifacts or paid services, a reviewed exact commit and one separately controlled manual dispatch. A run-attempt filter alone cannot prevent later dispatches. No deployment triggers. Verify cost, repository configuration, isolation, image provenance and all gates; disable the workflow afterward. Fail closed on incompatibility. Do not broaden permissions or relax controls to obtain a pass.

## Limits

The intended result is evidence about a single synthetic, ephemeral component stack. It is not evidence of a hosted platform's current schema, real user authentication, an application integration, production readiness, complete security, transactional concurrency, or delivery through any external connector.
