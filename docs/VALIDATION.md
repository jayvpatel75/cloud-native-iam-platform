# Validation record

Local execution on December 22, 2026, Windows, Python 3.14.7.

| Check | Observed result | Scope |
|---|---|---|
| `python -m pytest -q --disable-warnings` | **51 passed** | Real API and database operations; mocked HTTP identity-provider responses |
| `python scripts/offline_demo.py` | **12/12 expected decisions; 15 audit events** | Synthetic identities; actual route and directory transactions |
| `docker compose config --quiet` | **Exit 0** | Compose configuration syntax, not container execution |
| Keycloak + Docker smoke test | **Not verified locally** | Docker daemon access denied to execution environment; CI job configured |
| Terraform formatting/validation/mock test | **Not verified locally** | Terraform not installed; CI job configured, no apply |
| AWS operation | **Not performed** | No AWS resources provisioned or fees incurred |

The committed [offline report](../reports/offline-demo.json) is the actual output of the scenario runner, including observed and expected HTTP codes. It is authored regression evidence, not a real-world detection accuracy measure or performance benchmark.

Local dependencies already installed: FastAPI 0.110.0, Starlette 0.36.3, httpx 0.27.0, Pydantic 2.13.4, Uvicorn 0.29.0, pytest 8.1.1. Older framework versions emit Python 3.14 deprecation warnings. The pinned runtime requirements use more recent published FastAPI/httpx/Uvicorn versions; CI tests those pins on Python 3.13. Do not claim that the newer dependency set passed locally merely because the API passed against the existing environment. No dependency audit or independent penetration test is claimed.

## Requirements-to-tests mapping

| Requirement | Evidence |
|---|---|
| Authenticate intended access tokens | Parameterized negative introspection cases: activity, issuer, audience, expiration/nbf, token type, client/azp, scope and malformed values |
| Human and workload separation | Parameterized access matrix; workload client and scope checks |
| Immediate local offboarding | Lifecycle test rejects the same still-active upstream token after deactivation |
| Least privilege | No group yields 403; employee and client groups are isolated; report worker cannot provision |
| Correct lifecycle semantics | Duplicate-user conflict, strict active boolean, group add/remove, idempotent membership |
| Transactionality | Mixed known/unknown group member request must not partially apply |
| Fail closed | Timeout, redirect and malformed IdP response result in 503; missing/invalid authentication results in 401 |
| Input and output safety | Bounded request size, sanitized malformed JSON, no-store headers, rejected subject mutation and no bearer secrets in audited output |

CI jobs: API tests and offline scenario, Keycloak live smoke, Terraform formatting/validation/mocked plan. Check their individual actual statuses on the Actions page. A configured CI job is not proof of successful execution.

## Published CI evidence

[Run 1](https://github.com/jayvpatel75/cloud-native-iam-platform/actions/runs/51163595260): API tests, dependency consistency, offline demo, and Terraform formatting/initialization/validation/mock tests **passed**. The live Keycloak job built and started both containers, but `live_smoke.py` failed. The integration runner was then revised to report safe stage-specific diagnostics without logging credentials or tokens. This is not yet proof of live identity interoperability; consult later run results.

[Run 2](https://github.com/jayvpatel75/cloud-native-iam-platform/actions/runs/51164149774): API and Terraform jobs again **passed**. Keycloak issued both service tokens with client credentials; the simulated human form submission returned HTTP 400. A plausible cause is different handling of secure localhost cookies by an HTTP client versus a browser. The runner now uses an isolated headless Chromium context for human login without weakening cookie protections. Live success remains conditional on a subsequent successful integration run.

[Run 3](https://github.com/jayvpatel75/cloud-native-iam-platform/actions/runs/51164708016): API and Terraform jobs again **passed**. The real Keycloak service clients obtained tokens again, but the browser human-login stage timed out, so end-to-end OIDC login is not verified. The next revision separates a real service-only access/provisioning smoke step from the human browser check, preserving independent evidence rather than hiding the failure.
