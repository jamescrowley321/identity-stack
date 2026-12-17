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
    tenant_id = coalesce(local.descope_tenant_ids.acme, "missing-tenant")
    roles     = [descope_role.this["viewer"].name]
  }]

  lifecycle {
    # The tenant binding is set once, from the name lookup, and then pinned:
    # the refreshed state holds the live binding, and a later tenant created
    # or renamed to the same name cannot move the key. The
    # descope_acme_tenant_binding check warns when the name and the binding
    # disagree. To rebind on purpose, replace this resource.
    # No precondition on the name lookup here: once the key is bound, a
    # renamed or deleted tenant must not block every plan of the root. The
    # E2E_TEST_TENANT_ID precondition (github.tf) fails a plan that would bind
    # or write no tenant at all, and the check below warns about the rest.
    ignore_changes = [tenants]
  }
}

# The tenant the Acme key is actually bound to: the pinned binding, which is
# the lookup result only when the key is first created.
locals {
  # null when the key has no tenant: not created yet with a failed lookup, or
  # the binding was removed out of band (ignore_changes does not restore it).
  descope_acme_bound_tenant_id = try(one(descope_access_key.acme_api.tenants).tenant_id, null)
}

check "descope_acme_tenant_binding" {
  assert {
    condition     = local.descope_tenant_ids.acme == local.descope_acme_bound_tenant_id
    error_message = "The tenant named \"${var.descope_tenant_names.acme}\" (${coalesce(local.descope_tenant_ids.acme, "none")}) is not the one descope_access_key.acme_api is bound to (${coalesce(local.descope_acme_bound_tenant_id, "none")}). The binding is pinned and was not changed. If the tenant was renamed or another one took its name, fix it in Descope; to rebind on purpose, replace descope_access_key.acme_api."
  }
}
