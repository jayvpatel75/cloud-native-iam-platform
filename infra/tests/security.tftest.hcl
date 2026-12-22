mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = {
      names = ["us-east-2a", "us-east-2b"]
    }
  }
  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

run "private_network_and_security_defaults" {
  command = plan
  assert {
    condition     = alltrue([for subnet in aws_subnet.app : !subnet.map_public_ip_on_launch])
    error_message = "Application subnets must not assign public addresses."
  }
  assert {
    condition     = alltrue([for subnet in aws_subnet.db : !subnet.map_public_ip_on_launch])
    error_message = "Database subnets must not assign public addresses."
  }
  assert {
    condition     = aws_vpc_security_group_ingress_rule.database_from_app.from_port == 5432 && aws_vpc_security_group_ingress_rule.database_from_app.to_port == 5432
    error_message = "Database ingress must be restricted to PostgreSQL."
  }
  assert {
    condition     = aws_ecr_repository.gateway.image_tag_mutability == "IMMUTABLE"
    error_message = "Image tags must be immutable."
  }
  assert {
    condition     = aws_cloudwatch_log_group.gateway.retention_in_days == 30
    error_message = "Logs must have an explicit retention period."
  }
}
