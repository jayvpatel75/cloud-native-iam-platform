# Learn and explain IdentityBridge

Start with `python scripts/offline_demo.py`; then inspect `api.py`, `auth.py` and `store.py`. Explain the code in your own words before the interview. This is a portfolio implementation built with AI assistance, not professional production IAM experience.

## 60-second project introduction

I built IdentityBridge with AI assistance to practice building secure IAM platform services. The problem is that a valid identity token alone does not mean a user should have access to a specific application. I created a FastAPI resource server that delegates access-token verification to an identity provider, then checks a local directory and group-based policies. I separated human identities from service workloads, implemented a limited SCIM provisioning interface for onboarding, group membership and deactivation, and recorded authorization decisions in an audit trail. I tested valid and denied access, incorrect tokens, identity-provider outages, and offboarding with an otherwise valid token. I also authored an AWS Terraform infrastructure blueprint and configured CI jobs for the Python tests, Keycloak integration and Terraform checks. The current validated scope is the local API and synthetic introspection tests; the remaining validation status is documented separately.

## Interview questions and concise answers

**Authentication vs authorization?** Authentication establishes identity. Authorization determines permitted actions. IdentityBridge checks the intended access token first and then the required application group or workload scope.

**OAuth 2.0 vs OIDC?** OAuth is an authorization framework for delegated or service access. OIDC adds an identity layer to support user authentication. Use the access token at the API, not the ID token. Authorization code + PKCE protects the code exchange in the configured local flow.

**Why Keycloak instead of implementing an IdP?** It provides maintained protocol implementations. My service focuses on resource authorization and lifecycle handling. I avoided implementing signatures and authentication protocols myself.

**How do you prevent token misuse?** Introspection requires authenticated communication with the configured provider; check active, issuer, audience, expiry, token type and client identity. Reject unexpected scopes/clients at each protected route.

**Why introspect instead of just locally validating JWTs?** It provides a provider-authoritative token activity check. The trade-off is latency and dependency availability. Timeout and fail-closed 503 handling are deliberate; production could use signed JWT verification with a suitable revocation strategy.

**How does offboarding work?** The provisioner sets the application directory user inactive. The next human request evaluates active state and membership in the database, even with the same valid upstream token. This does not globally revoke tokens or disable other systems.

**What is SCIM?** A standard HTTP protocol for identity provisioning. The lab implements a subset of Users and Groups resources and PATCH operations; it does not claim full SCIM compatibility.

**What is SAML?** A federation standard that uses signed XML assertions, commonly for enterprise SSO. SAML is not implemented in this lab; I understand how a future service-provider integration could support legacy apps.

**What is service identity?** A machine authenticates independently of a human. The `report-worker` uses a client identity and workload.read scope; provisioning requires a different service client and scope. A reporting token cannot grant itself user privileges.

**How do you handle failures?** Invalid/expired token 401, valid identity without permission 403, IdP/directory outage 503. No allow-on-error. SQL operations use transactions. Circuit breakers and redundant services are future work.

**How would you deploy in AWS?** Use private ECS Fargate services, ECR, TLS ALB, encrypted RDS PostgreSQL, secret injection, CloudWatch logging, locked-down security groups and separate task/execution roles. The repository contains only the infrastructure foundation; the PostgreSQL adapter and end-to-end cloud deployment are future work.

**How did you use AI?** I used AI assistance to implement and test code. The development process included specification-driven tests, reviewing authorization boundaries, negative test scenarios, checking that deactivation still rejects old tokens, and verifying that audit logs omit secrets. I should be able to show tests and explain the limitations. Do not claim independent authorship or testing you did not perform.

## Five-minute rehearsal

1. Explain the architectural arrows without reading the README.
2. Run the offline demo and explain why 401, 403 and 503 differ.
3. Open the lifecycle test and trace the same-token offboarding assertion.
4. Open the workload policy and show why scope alone is insufficient.
5. Explain two AWS modernization trade-offs and what remains unimplemented.
