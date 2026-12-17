# Access keys for programmatic API access.
# Keys can be global or scoped to specific tenants with roles.

resource "descope_access_key" "integration_tests" {
  project_id  = descope_project.main.id
  name        = "Integration Tests"
  description = "Access key used by CI integration tests for client credentials flow"
}

# Example: tenant-scoped access key with viewer role
resource "descope_access_key" "acme_api" {
  project_id  = descope_project.main.id
  name        = "Acme API Key"
  description = "Programmatic access for Acme Corp integrations"

  tenants = [{
    # A missing tenant becomes a marker the E2E_TEST_TENANT_ID precondition
    # (github.tf) refuses with an explicit message, instead of the provider's
    # generic "required attribute" error on null. It only matters when the key
    # is created: after that, ignore_changes keeps the live binding.
    tenant_id = coalesce(
      local.descope_tenant_ids.acme,
      length(local.descope_tenant_id_candidates.acme) > 1 ? "ambiguous-tenant" : "missing-tenant",
    )
    roles = [descope_role.this["viewer"].name]
  }]

  lifecycle {
    # The whole tenant binding is pinned: after creation the planned value is
    # the refreshed live binding, so a tenant created or renamed to the same
    # name cannot move the key, and a binding added or removed in Descope is
    # caught by the E2E_TEST_TENANT_ID preconditions (github.tf) instead of
    # being silently rewritten. Those preconditions also fail the plan when the
    # key's roles in the tenant drift from the configured ones. To rebind on
    # purpose, replace this resource.
    ignore_changes = [tenants]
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
    condition     = local.descope_tenant_ids.acme == local.descope_acme_bound_tenant_id
    error_message = "The tenant named \"${var.descope_tenant_names.acme}\" (${coalesce(local.descope_tenant_ids.acme, "${length(local.descope_tenant_id_candidates.acme)} tenants with that name")}) is not the one descope_access_key.acme_api is bound to (${coalesce(local.descope_acme_bound_tenant_id, "none")}). The binding is pinned and was not changed. If the tenant was renamed or another one took its name, fix it in Descope; to rebind on purpose, replace descope_access_key.acme_api."
  }
}
