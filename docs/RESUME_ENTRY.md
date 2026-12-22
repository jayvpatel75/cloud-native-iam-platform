# Resume-ready project entry

Use these bullets after understanding the code and reviewing the tests. Keep the project under Projects, not professional experience.

**IdentityBridge — Enterprise Identity & Access Management Lab**  
Python, FastAPI, OAuth 2.0/OIDC, SCIM, SQLite, Docker, Terraform, GitHub Actions  
https://github.com/jayvpatel75/cloud-native-iam-platform

- Developed a FastAPI IAM resource server with authenticated OAuth 2.0 token introspection, role-based authorization, active-account checks, scoped workload identities, and structured security audit logging.
- Implemented a SCIM 2.0 provisioning subset for user onboarding, group management, and deactivation; verified 51 automated tests and 12 synthetic scenarios, including denied access using a still-active token after offboarding.
- Designed and validated an AWS Terraform infrastructure blueprint with private VPC subnets, ECS, ECR, least-privilege IAM roles, Secrets Manager and CloudWatch using mocked Terraform tests in GitHub Actions; configured Docker-based Keycloak integration testing.

**Disclosure:** Built with AI assistance. Keycloak live interoperability and Terraform validation must be described according to their actual CI results. Real AWS deployment, production operation, SAML, full SCIM compatibility and measured scalability are not claimed. The design is separate from the tested local service.
