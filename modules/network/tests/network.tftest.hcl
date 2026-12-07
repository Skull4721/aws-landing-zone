# Native Terraform tests. `mock_provider` means no AWS credentials are
# needed and nothing is created; every run uses `command = plan`.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    override_during = plan
    defaults = {
      account_id = "123456789012"
      arn        = "arn:aws:iam::123456789012:user/test"
      user_id    = "AIDATESTUSER"
    }
  }

  mock_data "aws_partition" {
    override_during = plan
    defaults = {
      partition  = "aws"
      dns_suffix = "amazonaws.com"
    }
  }

  mock_data "aws_region" {
    override_during = plan
    defaults = {
      name = "us-east-1"
    }
  }

  mock_data "aws_availability_zones" {
    override_during = plan
    defaults = {
      names    = ["us-east-1a", "us-east-1b", "us-east-1c"]
      zone_ids = ["use1-az1", "use1-az2", "use1-az4"]
    }
  }

  mock_data "aws_iam_policy_document" {
    override_during = plan
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

variables {
  name_prefix          = "lz-test"
  flow_log_kms_key_arn = "arn:aws:kms:us-east-1:123456789012:key/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
}

run "nat_gateway_off_by_default" {
  command = plan

  assert {
    condition     = length(aws_nat_gateway.this) == 0 && length(aws_eip.nat) == 0 && length(aws_route.private_nat) == 0
    error_message = "No NAT gateway, Elastic IP or NAT route should exist by default (cost)."
  }
}

run "nat_gateway_when_enabled" {
  command = plan

  variables {
    enable_nat_gateway = true
  }

  assert {
    condition     = length(aws_nat_gateway.this) == 1 && length(aws_route.private_nat) == 1
    error_message = "Enabling NAT should create one NAT gateway and a default route for private subnets."
  }

  assert {
    condition     = aws_route.private_nat[0].destination_cidr_block == "0.0.0.0/0"
    error_message = "The NAT route must be the private default route."
  }
}

run "two_public_and_two_private_subnets_across_azs" {
  command = plan

  assert {
    condition     = length(aws_subnet.public) == 2 && length(aws_subnet.private) == 2
    error_message = "Expected two public and two private subnets by default."
  }

  assert {
    condition     = aws_subnet.public[0].availability_zone != aws_subnet.public[1].availability_zone
    error_message = "Subnets must be spread across different AZs."
  }

  assert {
    condition     = aws_subnet.public[0].cidr_block == "10.20.0.0/24" && aws_subnet.private[1].cidr_block == "10.20.11.0/24"
    error_message = "Subnet CIDRs should follow the documented /24 layout."
  }

  assert {
    condition     = alltrue([for s in concat(aws_subnet.public, aws_subnet.private) : s.map_public_ip_on_launch == false])
    error_message = "No subnet should hand out public IPs automatically."
  }
}

run "explicit_azs_and_three_az_layout" {
  command = plan

  variables {
    az_count           = 3
    availability_zones = ["us-west-2a", "us-west-2b", "us-west-2c"]
    vpc_cidr           = "10.40.0.0/20"
  }

  assert {
    condition     = [for s in aws_subnet.private : s.availability_zone] == ["us-west-2a", "us-west-2b", "us-west-2c"]
    error_message = "Explicit AZs must be used in order."
  }

  assert {
    condition     = aws_subnet.private[2].cidr_block == "10.40.12.0/24"
    error_message = "A /20 VPC should still get /24 subnets."
  }
}

run "flow_logs_capture_all_traffic_to_encrypted_group" {
  command = plan

  assert {
    condition     = aws_flow_log.this.traffic_type == "ALL" && aws_flow_log.this.log_destination_type == "cloud-watch-logs"
    error_message = "Flow logs must record all traffic to CloudWatch Logs."
  }

  assert {
    condition     = aws_cloudwatch_log_group.flow_logs.kms_key_id == var.flow_log_kms_key_arn
    error_message = "The flow log group must be KMS-encrypted."
  }
}

run "s3_gateway_endpoint_on_private_route_table" {
  command = plan

  assert {
    condition     = aws_vpc_endpoint.s3[0].vpc_endpoint_type == "Gateway" && aws_vpc_endpoint.s3[0].service_name == "com.amazonaws.us-east-1.s3"
    error_message = "A free S3 gateway endpoint should be created by default."
  }
}

run "rejects_invalid_cidr" {
  command = plan

  variables {
    vpc_cidr = "10.0.0.0/8"
  }

  expect_failures = [var.vpc_cidr]
}

run "rejects_single_az" {
  command = plan

  variables {
    az_count = 1
  }

  expect_failures = [var.az_count]
}
