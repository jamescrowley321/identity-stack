# Tenants are managed outside Terraform.
#
# The official descope/descope provider has no descope_tenant resource (none as
# of v1.5.0, released 2026-12-07; the upstream pull requests that would have
# added one, descope/terraform-provider-descope#344 and #487, were both closed
# unmerged, on 2026-12-02 and 2026-11-26). The
# two tenants this root used to create, Acme Corp and Globex Inc, stay in
# Descope untouched; this root now takes their IDs as inputs. Change a tenant in
# the Descope console or through the management API.
#
# These removed blocks record that the tenants left Terraform without being
# destroyed. They do not do the removal on their own: the official provider
# cannot read descope_tenant state at all ("no schema available"), so both
# addresses have to be taken out of the state with `terraform state rm` before
# the first plan with this provider. That is a step of the migration runbook in
# the pull request that made this change. With the addresses gone from the
# state, these blocks are no-ops.
removed {
  from = descope_tenant.acme

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_tenant.globex

  lifecycle {
    destroy = false
  }
}

variable "descope_tenant_acme_id" {
  description = "ID of the Acme Corp tenant in the Descope project. Scopes the acme_api access key and is written to the E2E_TEST_TENANT_ID GitHub Actions secret. Not a secret."
  type        = string

  validation {
    condition     = can(regex("^T[A-Za-z0-9]+$", var.descope_tenant_acme_id))
    error_message = "descope_tenant_acme_id must be a Descope tenant ID (starts with T); refusing to write an empty or malformed E2E_TEST_TENANT_ID secret."
  }
}

variable "descope_tenant_globex_id" {
  description = "ID of the Globex Inc tenant in the Descope project. Only published as an output. Not a secret."
  type        = string

  validation {
    condition     = can(regex("^T[A-Za-z0-9]+$", var.descope_tenant_globex_id))
    error_message = "descope_tenant_globex_id must be a Descope tenant ID (starts with T)."
  }
}
