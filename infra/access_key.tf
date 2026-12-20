# Access keys for programmatic API access.
# Keys can be global or scoped to specific tenants with roles.

resource "descope_access_key" "integration_tests" {
  project_id  = descope_project.main.id
  name        = "Integration Tests"
  description = "Access key used by CI integration tests for client credentials flow"
}

# The tenant the Acme key is first bound to, recorded once. Its input is
# descope_acme_tenant_id when set, otherwise the name lookup (tenants.tf), and
# ignore_changes keeps the first value, so later renames or
# look-alike tenants never change it. The key's precondition checks this
# recorded value rather than the live lookup: an unbound or ambiguous first
# bind is refused even by `terraform apply -target=descope_access_key.acme_api`,
# and a tenant renamed after the bind does not block plans.
resource "terraform_data" "descope_acme_first_bind" {
  input = local.descope_acme_expected_tenant_id

  lifecycle {
    ignore_changes = [input]

    # Never record a null: a run that creates this record before the tenant
    # resolves (say `apply -target` on it) fails here instead of storing null
    # for good. Once recorded, self.output is the stored value, so a tenant
    # renamed later does not trip it.
    postcondition {
      condition = self.output != null
      error_message = (
        var.descope_acme_tenant_id != null
        ? "Not recording the Acme tenant binding: no tenant named \"${var.descope_tenant_names.acme}\" has the ID descope_acme_tenant_id names (${var.descope_acme_tenant_id}). Check the ID, or the tenant's name in Descope."
        : "Not recording the Acme tenant binding: ${length(local.descope_tenant_id_candidates.acme)} tenants are named \"${var.descope_tenant_names.acme}\" (exactly 1 is needed). Create or rename the tenant in Descope, set descope_tenant_names.acme, or set descope_acme_tenant_id."
      )
    }
  }
}

# Example: tenant-scoped access key with viewer role
resource "descope_access_key" "acme_api" {
  project_id  = descope_project.main.id
  name        = "Acme API Key"
  description = "Programmatic access for Acme Corp integrations"

  tenants = [{
    # Only used when the key is created: after that, ignore_changes keeps the
    # live binding. The precondition below refuses a null first bind.
    tenant_id = terraform_data.descope_acme_first_bind.output
    roles     = [descope_role.this["viewer"].name]
  }]

  lifecycle {
    # The whole tenant binding is pinned: after creation the planned value is
    # the refreshed live binding, so a tenant created or renamed to the same
    # name cannot move the key, and a binding added or removed in Descope is
    # caught by the E2E_TEST_TENANT_ID preconditions (github.tf) instead of
    # being silently rewritten. Those preconditions also fail the plan when the
    # key's roles in the tenant drift from the configured ones. To rebind on
    # purpose, replace both terraform_data.descope_acme_first_bind and this
    # resource (`terraform apply -replace=terraform_data.descope_acme_first_bind
    # -replace=descope_access_key.acme_api`); replacing the key alone binds it
    # to the recorded tenant again.
    ignore_changes = [tenants]

    precondition {
      condition = terraform_data.descope_acme_first_bind.output != null
      error_message = (
        var.descope_acme_tenant_id != null
        ? "Cannot bind descope_access_key.acme_api: no tenant named \"${var.descope_tenant_names.acme}\" has the ID descope_acme_tenant_id names (${var.descope_acme_tenant_id})."
        : length(local.descope_tenant_id_candidates.acme) > 1
        ? "Cannot bind descope_access_key.acme_api: ${length(local.descope_tenant_id_candidates.acme)} tenants are named \"${var.descope_tenant_names.acme}\". Rename the extra ones in Descope."
        : "Cannot bind descope_access_key.acme_api: the Descope project has no tenant named \"${var.descope_tenant_names.acme}\". Create it, or set descope_tenant_names.acme to the tenant's name."
      )
    }
  }
}

# The tenant the Acme key is actually bound to: the pinned binding, which is
# the lookup result only when the key is first created.
locals {
  # The key is meant to have exactly one tenant. Any other count (a binding
  # removed or added out of band) gives null, and the E2E_TEST_TENANT_ID
  # precondition names the count.
  descope_acme_bound_tenants   = descope_access_key.acme_api.tenants == null ? [] : descope_access_key.acme_api.tenants
  descope_acme_bound_tenant_id = length(local.descope_acme_bound_tenants) == 1 ? local.descope_acme_bound_tenants[0].tenant_id : null
  descope_acme_bound_roles     = length(local.descope_acme_bound_tenants) == 1 ? toset(coalesce(local.descope_acme_bound_tenants[0].roles, [])) : toset([])
  descope_acme_expected_roles  = toset([descope_role.this["viewer"].name])
}

check "descope_acme_tenant_binding" {
  assert {
    condition     = local.descope_acme_expected_tenant_id == local.descope_acme_bound_tenant_id
    error_message = "The expected Acme tenant (${coalesce(local.descope_acme_expected_tenant_id, var.descope_acme_tenant_id != null ? "descope_acme_tenant_id ${var.descope_acme_tenant_id}, which no tenant named \"${var.descope_tenant_names.acme}\" has" : "${length(local.descope_tenant_id_candidates.acme)} tenants named \"${var.descope_tenant_names.acme}\"")}) is not the one descope_access_key.acme_api is bound to (${coalesce(local.descope_acme_bound_tenant_id, "none")}). The binding is pinned and was not changed. If the tenant was renamed or another one took its name, fix it in Descope; to rebind on purpose, replace both terraform_data.descope_acme_first_bind and descope_access_key.acme_api (terraform apply -replace=... -replace=...)."
  }
}
