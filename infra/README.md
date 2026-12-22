# AWS infrastructure-as-code blueprint

## Scope

This foundation is intentionally **not applied**. The code defines a VPC, two private app subnets and two private DB subnets across availability zones, security-group-to-security-group PostgreSQL access, RDS subnet group, ECS cluster, ECR repository, CloudWatch log group, Secrets Manager secret metadata, and distinct ECS execution/task IAM roles. An execution role may read only the intended secret, push logs to the intended log group, and pull from the intended ECR repository. The task role has no application AWS permissions yet. ECR's GetAuthorizationToken API requires wildcard resource scope; image operations target the repository ARN.

No AWS credentials, account or cloud resource is needed for mock testing. Do not apply these files for the portfolio demo: AWS resources may incur costs. The secret value is intentionally absent to avoid storing it in Terraform state. There are no public subnets or internet routes, and no ECS service or database instance.

```mermaid
flowchart TB
  subgraph AWS[AWS foundation - design only]
    subgraph VPC[Private VPC across two AZs]
      App[Application subnets / app SG]
      Data[DB subnets / private DB SG]
      App -->|PostgreSQL 5432 only| Data
    end
    Cluster[ECS cluster]
    ECR[ECR immutable images]
    Logs[CloudWatch logs]
    SM[Secrets Manager metadata]
    Exec[Execution role]
    Task[Task role - no grants]
    Exec --> ECR
    Exec --> Logs
    Exec --> SM
  end
  Future[Future: TLS ALB, service, RDS, endpoints, hardened IdP]
  Future -.-> App
```

## Safe validation

```sh
terraform fmt -check -recursive
terraform init -backend=false
terraform validate
terraform test
```

Run within `infra`. Provider installation requires network access. Tests use a mocked AWS provider and `command = plan`; they are not real AWS execution and won't validate remote IAM semantics like an actual cloud account. The mocked IAM document data source is a syntactic placeholder; review the source policy rather than treating the mock as policy proof.

## Production migration roadmap

1. Replace the local SQLite store with a tested PostgreSQL adapter, external encrypted RDS with backups, and schema migrations. Verify concurrency and transactional audit behavior.
2. Provision TLS ingress via an authenticated application load balancer and ACM certificate; allow inbound application traffic only from the ALB security group. Introduce VPC endpoints or controlled egress for ECR, logs, secrets and identity provider.
3. Define an ECS Fargate task and service with image digest pinning, separate execution/task IAM roles, secret injection, health checks, deployment rollback and autoscaling.
4. Harden identity-provider infrastructure with HTTPS, external persistent storage, key rotation and availability. Keep OIDC issuer and audience fixed across environments.
5. Implement centralized append-only audit retention, alerts, disaster recovery and secure CI deployment via short-lived federated credentials. No permanent AWS keys in GitHub.
