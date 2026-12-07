variable "name_prefix" {
  type        = string
  description = "Prefix for every resource name, for example \"lz-dev\". Lowercase letters, digits and hyphens."

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.name_prefix))
    error_message = "name_prefix must be 2-31 characters: lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "email_subscriptions" {
  type        = list(string)
  description = "Email addresses subscribed to the security alerts topic. Each address must confirm the subscription from the email AWS sends."
  default     = []

  validation {
    condition     = alltrue([for e in var.email_subscriptions : can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", e))])
    error_message = "Every entry in email_subscriptions must be an email address."
  }
}

variable "kms_deletion_window_in_days" {
  type        = number
  description = "Waiting period before the topic's KMS key is deleted after a destroy. 7-30 days; use 30 in production."
  default     = 30

  validation {
    condition     = var.kms_deletion_window_in_days >= 7 && var.kms_deletion_window_in_days <= 30
    error_message = "kms_deletion_window_in_days must be between 7 and 30."
  }
}

variable "tags" {
  type        = map(string)
  description = "Tags added to every taggable resource in this module."
  default     = {}
}
