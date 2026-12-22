# IdentityBridge — Enterprise IAM Engineering Lab

**Secure access for employees, external identities, and trusted workloads.**

Independent, AI-assisted portfolio project by Jay Patel. IdentityBridge implements a Python/FastAPI resource server, a local application identity directory, narrowly scoped workload identity, an auditable authorization policy, an OIDC integration configuration for Keycloak, and a Terraform AWS infrastructure blueprint. All accounts and resources are fictional. This is not a production or Goldman Sachs system.

[![IAM verification](https://github.com/jayvpatel75/cloud-native-iam-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/jayvpatel75/cloud-native-iam-platform/actions/workflows/ci.yml)

## Review in five minutes

1. Run `python -m pytest -q` to reproduce the security regression suite.
2. Run `python scripts/offline_demo.py` to see HTTP decisions from a complete synthetic joiner/mover/leaver and workload-access scenario.
3. Review [the architecture and security design](docs/ARCHITECTURE.md), [the threat model](SECURITY.md), and [the test evidence](docs/VALIDATION.md).
4. See [the Terraform blueprint](infra/) for how to prepare private AWS infrastructure and least-privilege service roles; no cloud deployment is required or claimed.

## Architecture

```mermaid
flowchart LR
  H[Employees / external identities] -->|Authorization code + PKCE| I[Keycloak identity provider]
  W[Reporting workload] -->|Client credentials| I
  P[Provisioning workload] -->|Client credentials| I
  H -->|Bearer access token| A[FastAPI resource server]
  W -->|Scoped access token| A
  P -->|SCIM Users / Groups| A
  A -->|Authenticated introspection| I
  A --> D[SQLite application directory]
  D --> R[Active status + RBAC]
  A --> R
  R --> E[Protected APIs / deny]
  A --> L[Security audit trail]
```

Authentication is delegated to Keycloak. The resource server validates token activity, issuer, audience, expiry, client identity, token type and scopes using an authenticated introspection response. A human identity must also be active in the application directory and have the relevant group. Machine identities require both the intended client and the intended scope. No unverified JWT decoding or custom cryptography is used.

| Control | Demonstrated behavior |
|---|---|
| Employee and external access | Separate group grants; default deny |
| Workload identity | `report-worker` may access its reporting API; it cannot provision users |
| Identity lifecycle | SCIM 2.0 subset creates application users, changes active state, and updates group membership |
| Offboarding | An otherwise-valid token loses access immediately after its local directory account is disabled |
| API security | Invalid tokens return 401, missing authorization 403, unavailable identity provider 503 |
| Audit | Structured actor/action/decision/reason records, without bearer tokens or request bodies |
| Cloud engineering | Terraform private subnets, ECS cluster, ECR, IAM roles, CloudWatch and Secrets Manager metadata; no `apply` |

## Offline quick start

Python 3.13 recommended. From the repository root:

```sh
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -q
python scripts/offline_demo.py
```

The offline demo exercises the real FastAPI routes and SQLite transactions through a test client. **Only the upstream identity-provider responses are mocked**; this does not establish live OAuth/OIDC interoperability. The output identifies test cases and observed HTTP status codes; no real credentials or external traffic are involved.

## Live Keycloak integration

Requires Docker Desktop or Docker Engine with Compose, access to the official image and package registry, and free localhost ports 8000 and 8080.

```sh
python scripts/prepare_demo.py
python -m pip install -r requirements-live.txt
python -m playwright install chromium
docker compose config --quiet
docker compose up -d --build
python scripts/live_smoke.py --machine-only
python scripts/live_smoke.py
```

Set up the local Python environment above before running the smoke script. The setup generates separate random local secrets. The live runner uses a fresh Playwright Chromium context for the local authorization-code flow with S256 PKCE, obtains service access tokens using client credentials, and checks access decisions and offboarding against the real local Keycloak/FastAPI services. It does not modify secure-cookie settings or bypass browser protections. It prints only status outcomes. The generated realm file and `.env` are private, ignored files. Never upload or share them.

API reference: <http://127.0.0.1:8000/docs>. Keycloak administration: <http://localhost:8080>. Development services bind host ports to loopback, use HTTP only for this explicit local lab, and **must not be exposed to an external network**. The smoke runner is a local integration test, not a production login client or a generic browser automation tool.

Stop the demo with `docker compose down`. To remove the **disposable lab directory database** as well, explicitly use `docker compose down -v`; this deletes the associated test volume.

## AWS infrastructure blueprint (no spending)

The `infra` directory is a **design-stage foundation**, not a deployable end-to-end AWS application. It intentionally omits the ECS service, ALB and RDS instance until an actual PostgreSQL adapter, TLS ingress, resource connectivity and deployment runbook are ready. It contains no secret values and does not require an AWS account for mocked tests.

```sh
terraform -chdir=infra fmt -check -recursive
terraform -chdir=infra init -backend=false
terraform -chdir=infra validate
terraform -chdir=infra test
```

Provider binaries must be downloadable. The test uses a mock AWS provider. **Do not run `terraform apply`** unless deliberately preparing a real, authorized deployment with a cost budget. The local stack and tests require no cloud spending. See [AWS design](infra/README.md).

## Validation scope and limitations

- Python security tests and the offline walkthrough are exercised locally; see the validation record for exact dependency versions.
- Live Keycloak/Compose and Terraform checks are separate CI jobs; inspect their actual results rather than assuming a configured workflow passed.
- SCIM supports a documented subset, not complete RFC 7643/7644 conformity. It provisions the *application directory*, not new Keycloak accounts; identity-provider enrollment is separate.
- SQLite is appropriate for a local single-instance lab. High availability, PostgreSQL migration, remote logging, key rotation, TLS ingress, SAML integration, MFA, and cloud operation are future work.
- AI-assisted code was reviewed via test cases and threat analysis. No independent penetration test, production readiness or compliance certification is claimed.

## Engineering references

- [OAuth 2.0 token introspection (RFC 7662)](https://www.rfc-editor.org/rfc/rfc7662)
- [PKCE (RFC 7636)](https://www.rfc-editor.org/rfc/rfc7636)
- [SCIM protocol (RFC 7644)](https://www.rfc-editor.org/rfc/rfc7644)
- [Keycloak OpenID Connect](https://www.keycloak.org/securing-apps/oidc-layers)
- [Terraform validate](https://developer.hashicorp.com/terraform/cli/commands/validate)
