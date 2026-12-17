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
    tenant_id = local.descope_tenant_ids.acme
    roles     = [descope_role.this["viewer"].name]
  }]

  lifecycle {
    # The tenant binding is set once, from the name lookup, and then pinned:
    # the refreshed state holds the live binding, and a later tenant created
    # or renamed to the same name cannot move the key. The
    # descope_acme_tenant_binding check warns when the name and the binding
    # disagree. To rebind on purpose, replace this resource.
    ignore_changes = [tenants]

    precondition {
      condition     = local.descope_tenant_ids.acme != null
      error_message = "The Descope project has no tenant named \"${var.descope_tenant_names.acme}\"; create it, or set descope_tenant_names.acme to the tenant's name."
    }
  }
}

# The tenant the Acme key is actually bound to: the pinned binding, which is
# the lookup result only when the key is first created.
locals {
  descope_acme_bound_tenant_id = one(descope_access_key.acme_api.tenants).tenant_id
}

check "descope_acme_tenant_binding" {
  assert {
    condition     = local.descope_tenant_ids.acme == local.descope_acme_bound_tenant_id
    error_message = "The tenant named \"${var.descope_tenant_names.acme}\" (${coalesce(local.descope_tenant_ids.acme, "none")}) is not the one descope_access_key.acme_api is bound to (${local.descope_acme_bound_tenant_id}). The binding is pinned and was not changed. If the tenant was renamed or another one took its name, fix it in Descope; to rebind on purpose, replace descope_access_key.acme_api."
  }
}
