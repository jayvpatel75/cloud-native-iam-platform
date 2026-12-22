# Threat model and safe operating boundaries

This is a defensive local lab with fictional identities. Do not expose Keycloak `start-dev`, the test gateway, or the generated credential files to an untrusted network. Do not use real employer accounts, secrets or personal information.

## Threats and controls

| Threat | Implemented control | Residual risk |
|---|---|---|
| Forged, expired or wrong-audience token | Authenticate to fixed introspection endpoint; reject inactive/incorrect claims | Trust in IdP and its configuration; bearer theft until expiration or revocation |
| Workload confused with employee | Explicit human/workload classification by allowed client ID; service permissions require client AND scope | A stolen authorized workload credential still has its narrow access |
| Employee retains access after departure | Transactional active check on every protected human request | Keycloak account and unrelated applications must be disabled separately; in-flight requests may finish |
| Privilege escalation through SCIM | Provisioner-only route, directory constraint checks, no externalId mutation | Provisioner is powerful inside this app; real governance needs approval, stronger credential protection and oversight |
| Credential leakage through logging | No raw bearer tokens, request bodies, or credential values in audit records; no access log in Docker | Host and process access, local `.env`, debug logs and external systems need separate controls |
| IdP SSRF / redirects | Fixed config endpoint, HTTPS except explicit loopback demo, redirects/proxies disabled, timeout | Deployment DNS, TLS and trusted configuration must be secured |
| Malformed and oversized requests | 16 KiB bound for mutating API bodies; strict JSON and boolean validation; no input echoes | Edge rate limits, connection and header limits, slow-client defenses needed for production |
| Directory corruption or injection | Parameterized SQL, unique constraints, foreign keys, atomic changes | SQLite file access can change records; audit is not tamper-evident or remotely immutable |
| Infrastructure exposure | Private-subnet Terraform design, narrow IAM resources, no hardcoded cloud secrets | Blueprint is not production network deployment or security certification |

## Responsible use and credentials

The random local-only credentials generated into `.env` and `.demo/` are excluded from source publication. Never commit `.env`, real directory databases, tokens, Terraform states or unredacted logs. Production would require secret manager injection, secret rotation and encryption in transit, mTLS or another validated trust model between services, hardened IdP settings, real MFA, and separate monitoring/incident response.

The project is not a SAML integration, identity federation service, complete SCIM server, real AWS deployment, or evaluated PKI system. Report vulnerabilities by using the repository issue tracker without posting real credentials or personal data.
