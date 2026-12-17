variable "e2e_test_email" {
  description = <<-EOT
    Email address for the E2E test user, which must hold the admin role in the
    Acme tenant. Written to the E2E_TEST_EMAIL GitHub Actions secret.

    No default, for the same reason as descope_management_key: a blank value
    here silently disables authenticated E2E coverage rather than failing.
  EOT
  type        = string

  validation {
    condition     = length(trimspace(var.e2e_test_email)) > 0
    error_message = "e2e_test_email must be non-empty; refusing to overwrite the CI secret with a blank value."
  }
}

variable "descope_expired_token" {
  description = <<-EOT
    A Descope session JWT that has already expired, written to the
    DESCOPE_EXPIRED_TOKEN GitHub Actions secret and consumed by the negative
    auth tests. An expired token stays expired, so this is a static fixture —
    mint a fresh one only if the project's signing keys change.

    No default, for the same reason as descope_management_key: a blank value
    here silently disables the tests that depend on it rather than failing.
  EOT
  type        = string
  sensitive   = true

  validation {
    condition     = length(trimspace(var.descope_expired_token)) > 0
    error_message = "descope_expired_token must be non-empty; refusing to overwrite the CI secret with a blank value."
  }
}

# GitHub Actions
variable "github_repository" {
  description = "GitHub repository name (without owner) for CI secrets"
  type        = string
  default     = "identity-stack"
}

# Session settings
variable "descope_project_name" {
  description = "Display name for the Descope project"
  type        = string
  default     = "identity-stack"
}

variable "session_token_expiration" {
  description = "Session (access) token lifetime"
  type        = string
  default     = "10 minutes"

  # The format the provider accepts, and the one lookups.tf parses to compare
  # durations in seconds.
  validation {
    condition     = can(regex("^[0-9]+ (second|minute|hour|day|week)s?$", var.session_token_expiration))
    error_message = "session_token_expiration must be \"<number> <seconds|minutes|hours|days|weeks>\", e.g. \"10 minutes\"."
  }
}

variable "refresh_token_expiration" {
  description = "Refresh token lifetime"
  type        = string
  default     = "4 weeks"

  # The format the provider accepts, and the one lookups.tf parses to compare
  # durations in seconds.
  validation {
    condition     = can(regex("^[0-9]+ (second|minute|hour|day|week)s?$", var.refresh_token_expiration))
    error_message = "refresh_token_expiration must be \"<number> <seconds|minutes|hours|days|weeks>\", e.g. \"4 weeks\"."
  }
}

variable "enable_inactivity" {
  description = "Expire refresh tokens after a period of inactivity"
  type        = bool
  default     = true
}

variable "inactivity_time" {
  description = "Inactivity timeout (must be >= 10 minutes)"
  type        = string
  default     = "30 minutes"

  # The format the provider accepts, and the one lookups.tf parses to compare
  # durations in seconds.
  validation {
    condition     = can(regex("^[0-9]+ (second|minute|hour|day|week)s?$", var.inactivity_time))
    error_message = "inactivity_time must be \"<number> <seconds|minutes|hours|days|weeks>\", e.g. \"30 minutes\"."
  }

  validation {
    condition = try(
      tonumber(split(" ", var.inactivity_time)[0]) * lookup(
        { second = 1, minute = 60, hour = 3600, day = 86400, week = 604800 },
        trimsuffix(split(" ", var.inactivity_time)[1], "s"), 0
      ) >= 600,
      false
    )
    error_message = "inactivity_time must be at least 10 minutes (Descope's minimum)."
  }
}
