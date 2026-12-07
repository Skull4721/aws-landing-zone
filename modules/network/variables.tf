variable "name_prefix" {
  type        = string
  description = "Prefix for resource names, for example \"lz-dev\"."

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.name_prefix))
    error_message = "name_prefix must be 2-31 characters: lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "vpc_cidr" {
  type        = string
  description = "IPv4 CIDR block for the VPC. A /16 leaves room for /24 subnets per AZ."
  default     = "10.20.0.0/16"

  validation {
    # Both checks are wrapped in can() because && does not short-circuit.
    condition     = can(cidrhost(var.vpc_cidr, 0)) && can(regex("/(1[6-9]|20)$", var.vpc_cidr))
    error_message = "vpc_cidr must be a valid IPv4 CIDR between /16 and /20."
  }
}

variable "az_count" {
  type        = number
  description = "Number of Availability Zones to spread subnets across (2 or 3)."
  default     = 2

  validation {
    condition     = contains([2, 3], var.az_count)
    error_message = "az_count must be 2 or 3."
  }
}

variable "availability_zones" {
  type        = list(string)
  description = "Explicit Availability Zone names. Leave empty to use the first az_count zones the region reports as available."
  default     = []

  validation {
    condition     = length(var.availability_zones) == 0 || length(var.availability_zones) >= var.az_count
    error_message = "availability_zones must be empty or list at least az_count zones."
  }
}

variable "enable_nat_gateway" {
  type        = bool
  description = "Create one NAT gateway so private subnets can reach the internet. Off by default because a NAT gateway is billed per hour even when idle."
  default     = false
}

variable "enable_s3_gateway_endpoint" {
  type        = bool
  description = "Add an S3 gateway endpoint to the private route table. Gateway endpoints have no hourly charge and keep S3 traffic off the NAT gateway."
  default     = true
}

variable "flow_log_traffic_type" {
  type        = string
  description = "Which traffic VPC flow logs record: ACCEPT, REJECT or ALL."
  default     = "ALL"

  validation {
    condition     = contains(["ACCEPT", "REJECT", "ALL"], var.flow_log_traffic_type)
    error_message = "flow_log_traffic_type must be ACCEPT, REJECT or ALL."
  }
}

variable "flow_log_retention_days" {
  type        = number
  description = "Retention for the VPC flow log group. Must be a value CloudWatch Logs accepts."
  default     = 30

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.flow_log_retention_days)
    error_message = "flow_log_retention_days must be one of the values CloudWatch Logs supports."
  }
}

variable "flow_log_kms_key_arn" {
  type        = string
  description = "KMS key ARN that encrypts the flow log group. Its key policy must allow the CloudWatch Logs service (the logging module's kms_key_arn does)."

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:kms:", var.flow_log_kms_key_arn))
    error_message = "flow_log_kms_key_arn must be a KMS key ARN."
  }
}

variable "tags" {
  type        = map(string)
  description = "Tags added to every taggable resource in this module."
  default     = {}
}
