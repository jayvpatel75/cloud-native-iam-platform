# Architecture and engineering decisions

## Requirements

- A human user needs a valid, intended access token and an active directory identity. An authenticated client must not inherit employee access.
- A workload is distinct from a human. A reporting workload has only reporting access; an explicit provisioning workload can create users and grant application groups.
- Offboarding must take effect at the resource server even while an upstream token remains active. Audit actions must not store credentials or bearer tokens.
- Identity provider failure must fail closed, without presenting an operational outage as an invalid credential.
- A local demonstration must not require paid services. Future AWS migration remains a separate architecture exercise.

## Components and contracts

| Component | Responsibility |
|---|---|
| `scripts/prepare_demo.py` | Generates private per-environment secrets, Keycloak realm, web client and independent service clients. |
| `identitybridge/auth.py` | Authenticated HTTP token introspection with timeout, no redirects/proxies, and strict issuer/audience/expiration/token/client checks. |
| `identitybridge/api.py` | API routing, allow/deny policy, bounded input, sanitized errors, independent liveness/directory readiness. |
| `identitybridge/store.py` | Parameterized SQLite operations, unique identities, foreign-key-protected groups, transactions and audit. |
| `scripts/offline_demo.py` | Executes the application against a deterministic simulated identity provider. |
| `scripts/live_smoke.py` | Local Keycloak interoperability test, configured but verified separately. |
| `infra/` | AWS Terraform infrastructure design, separated from local services and not applied. |

### Human access sequence

```mermaid
sequenceDiagram
    participant U as Human client
    participant K as Keycloak
    participant A as Resource API
    participant D as Directory & audit
    U->>K: Authorization code + PKCE
    K-->>U: Access token
    U->>A: GET /v1/employee + bearer
    A->>K: Authenticated introspection
    K-->>A: Active, issuer, audience, expiry, client, sub
    A->>D: Transactional active + employees check
    D-->>A: Allow or deny, recorded
    A-->>U: 200 or 403
```

### Authorization matrix

| Principal | Employee portal | Client portal | Workload API | Provisioning | Audit |
|---|---|---|---|---|---|
| Active human in employees group | Allow | Deny unless separately granted | Deny | Deny | Deny unless separately granted |
| Active human in clients group | Deny unless separately granted | Allow | Deny | Deny | Deny unless separately granted |
| Active human in auditors group | Deny unless separately granted | Deny unless separately granted | Deny | Deny | Allow |
| report-worker with workload.read | Deny | Deny | Allow | Deny | Deny |
| identity-provisioner with identity.provision | Deny | Deny | Deny | Allow | Deny |
| Inactive or unprovisioned human | Deny | Deny | Deny | Deny | Deny |

Each row assumes a valid identity token. A 401 response means authentication could not be established. A 403 means authentication passed but policy denied. A 503 means the directory or IdP was unavailable. Group membership and `active` state are fetched on each human authorization; there is no stale authorization cache. A request already authorized before deactivation could still complete; stronger transactional resource updates would be needed for a financial operation.

### SCIM contract (deliberately limited)

| Endpoint | Method | Supported semantics |
|---|---|---|
| `/scim/v2/Users` | GET | List up to 1000 users; no filters or paging |
| `/scim/v2/Users` | POST | `schemas`, `externalId` (stable upstream subject), `userName`, boolean `active` |
| `/scim/v2/Users/{id}` | GET | Read single application identity |
| `/scim/v2/Users/{id}` | PATCH | One `replace active` operation |
| `/scim/v2/Groups` | GET | Read three predefined application groups |
| `/scim/v2/Groups/{id}` | PATCH | Add existing members, remove one by supported value filter |

Group operations are transactional: all referenced users must exist before membership changes are made. Duplicate group grants are idempotent. Identity duplicates return 409. User subject changes are rejected. This is a limited provisioning API inspired by SCIM; it does not claim interoperability certification, discovery, full filtering, PATCH semantics, tenant isolation, or an upstream IdP provisioning connector.

## Trade-offs

- **Introspection versus local JWT verification:** online checks delegate token validation and provide fresher token activity; the dependency adds latency and a failure mode. Timeouts and fail-closed semantics make that explicit. Production could use a cached JWKS with strict signing algorithms, appropriate cache bounds, and a revocation strategy; never trust a decoded token without verification.
- **Local active state versus token lifetime:** a token can be valid while an application entitlement has been removed. Checking both prevents a local leaver continuing to use the old token; it does not globally invalidate all tokens.
- **SQLite versus PostgreSQL:** local transaction reproducibility versus multi-instance scale. Before deploying an ECS service, move directory and audit into a tested PostgreSQL adapter, add migrations, indexes, connection pooling and backups. Use trusted service-to-service networking.
- **Predefined group grants versus a generic policy language:** predictable defaults and easier testing, but fewer business rules. The active-account attribute is checked with role membership; this is not a general ABAC engine.
- **Availability versus security:** failed introspection yields 503 and no protected data. Production should instrument latency/errors, avoid retry storms, and establish a recovery objective. A circuit breaker and redundancy are future work.
