terraform {
  required_version = ">= 1.7.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type    = string
  default = "us-east-2"
}

variable "name" {
  type    = string
  default = "identitybridge-lab"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,30}$", var.name))
    error_message = "Name must be a short lowercase resource prefix."
  }
}

data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  tags = { Project = var.name, Purpose = "IAM blueprint - do not apply for local demo" }
}

resource "aws_vpc" "iam" {
  cidr_block           = "10.42.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = local.tags
}

# Private subnets only. Internet/NAT, VPC endpoints and TLS ingress are future deployment decisions.
resource "aws_subnet" "app" {
  count                   = 2
  vpc_id                  = aws_vpc.iam.id
  cidr_block              = cidrsubnet(aws_vpc.iam.cidr_block, 8, count.index + 1)
  availability_zone       = data.aws_availability_zones.available.names[count.index]
  map_public_ip_on_launch = false
  tags                    = local.tags
}

resource "aws_subnet" "db" {
  count                   = 2
  vpc_id                  = aws_vpc.iam.id
  cidr_block              = cidrsubnet(aws_vpc.iam.cidr_block, 8, count.index + 11)
  availability_zone       = data.aws_availability_zones.available.names[count.index]
  map_public_ip_on_launch = false
  tags                    = local.tags
}

resource "aws_security_group" "app" {
  name        = "${var.name}-app"
  description = "Private application tasks; no public ingress"
  vpc_id      = aws_vpc.iam.id
  tags        = local.tags
}

resource "aws_security_group" "db" {
  name        = "${var.name}-db"
  description = "Database accepts only application security group"
  vpc_id      = aws_vpc.iam.id
  tags        = local.tags
}

resource "aws_vpc_security_group_ingress_rule" "database_from_app" {
  security_group_id            = aws_security_group.db.id
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  description                  = "PostgreSQL from application task security group"
  tags                         = local.tags
}

resource "aws_vpc_security_group_egress_rule" "app_to_database" {
  security_group_id            = aws_security_group.app.id
  referenced_security_group_id = aws_security_group.db.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  description                  = "Application to database only"
  tags                         = local.tags
}

resource "aws_db_subnet_group" "directory" {
  name       = var.name
  subnet_ids = aws_subnet.db[*].id
  tags       = local.tags
}

# No RDS instance until the application has a tested PostgreSQL adapter and migration.
resource "aws_ecs_cluster" "gateway" {
  name = var.name
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
  tags = local.tags
}

resource "aws_ecr_repository" "gateway" {
  name                 = var.name
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration {
    scan_on_push = true
  }
  encryption_configuration {
    encryption_type = "AES256"
  }
  tags = local.tags
}

resource "aws_cloudwatch_log_group" "gateway" {
  name              = "/ecs/${var.name}"
  retention_in_days = 30
  tags              = local.tags
}

# Secret metadata only: never put a secret_string in Terraform state.
resource "aws_secretsmanager_secret" "oidc" {
  name                    = "${var.name}/oidc-introspection"
  recovery_window_in_days = 7
  tags                    = local.tags
}

data "aws_iam_policy_document" "ecs_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "execution" {
  name               = "${var.name}-execution"
  assume_role_policy = data.aws_iam_policy_document.ecs_trust.json
  tags               = local.tags
}

resource "aws_iam_role" "task" {
  name               = "${var.name}-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_trust.json
  tags               = local.tags
}

data "aws_iam_policy_document" "execution" {
  statement {
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"] # This API does not support resource-level permissions.
  }
  statement {
    actions   = ["ecr:BatchCheckLayerAvailability", "ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage"]
    resources = [aws_ecr_repository.gateway.arn]
  }
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.gateway.arn}:*"]
  }
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.oidc.arn]
  }
}

resource "aws_iam_role_policy" "execution" {
  name   = "${var.name}-execution"
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.execution.json
}

output "gateway_cluster" {
  value = aws_ecs_cluster.gateway.name
}

output "app_subnets" {
  value = aws_subnet.app[*].id
}

output "database_subnet_group" {
  value = aws_db_subnet_group.directory.name
}
