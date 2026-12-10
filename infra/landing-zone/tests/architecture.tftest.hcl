mock_provider "aws" {}
mock_provider "aws" {
  alias = "archive"
}
mock_provider "aws" {
  alias = "security"
}

mock_provider "aws" {
  alias = "workload"
}

variables {
  region                       = "us-east-1"
  management_account_id        = "111111111111"
  log_archive_account_id       = "222222222222"
  security_account_id          = "333333333333"
  workload_account_id          = "444444444444"
  workload_profile             = "fixture-workload"
  security_audit_principal_arn = "arn:aws:iam::333333333333:role/fixture-audit-operator"
  workload_ou_id               = "ou-abcd-12345678"
  organization_id              = "o-abcdefghij"
  archive_bucket_name          = "portfolio-fixture-security-logs"
  management_profile           = "fixture-management"
  archive_profile              = "fixture-archive"
  security_profile             = "fixture-security"
  config_aggregation_role_arn  = "arn:aws:iam::333333333333:role/fixture-config-aggregation"
}

run "plan_organization_guardrails" {
  command = plan

  assert {
    condition     = aws_cloudtrail.organization.is_organization_trail && aws_cloudtrail.organization.is_multi_region_trail && aws_cloudtrail.organization.enable_log_file_validation
    error_message = "Expected a multiregion organization trail with log file validation."
  }

  assert {
    condition     = aws_organizations_policy_attachment.workload.target_id == var.workload_ou_id
    error_message = "The audit policy must attach to the workload OU."
  }

  assert {
    condition     = aws_s3_bucket_public_access_block.archive.block_public_policy && aws_s3_bucket_versioning.archive.versioning_configuration[0].status == "Enabled"
    error_message = "The archive must block public policies and keep object versions."
  }

  assert {
    condition     = aws_config_configuration_aggregator.organization.organization_aggregation_source[0].all_regions
    error_message = "AWS Config aggregation must cover all regions."
  }
}

run "reject_reused_account" {
  command = plan

  variables {
    security_account_id = "222222222222"
  }

  expect_failures = [aws_s3_bucket.archive]
}

run "plan_segmented_workload" {
  command = plan

  assert {
    condition     = !aws_subnet.workload.map_public_ip_on_launch && length(aws_route_table.workload.route) == 0
    error_message = "Workload subnets must avoid public IP assignment and custom routes."
  }
  assert {
    condition     = aws_vpc_security_group_ingress_rule.client_https.ip_protocol == "tcp" && aws_vpc_security_group_ingress_rule.client_https.from_port == 443 && aws_vpc_security_group_ingress_rule.client_https.to_port == 443 && aws_vpc_security_group_egress_rule.service_https.from_port == 443 && aws_vpc_security_group_egress_rule.service_https.to_port == 443
    error_message = "Only HTTPS may be explicitly allowed between the fixture client and service."
  }
  assert {
    condition     = one(jsondecode(aws_iam_role_policy.workload_audit_reader.policy).Statement).Action == "s3:GetObject" && one(jsondecode(aws_iam_role_policy.workload_audit_reader.policy).Statement).Resource == "arn:aws:s3:::portfolio-fixture-security-logs/AWSLogs/o-abcdefghij/444444444444/CloudTrail/*"
    error_message = "The audit reader must be read-only and confined to the designated CloudTrail prefix."
  }
}

run "reject_wrong_account_audit_operator" {
  command = plan

  variables {
    security_audit_principal_arn = "arn:aws:iam::444444444444:role/fixture-workload-operator"
  }

  expect_failures = [aws_iam_role.workload_audit_reader]
}
