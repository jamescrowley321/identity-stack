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
    precondition {
      condition     = local.descope_tenant_ids.acme != null
      error_message = "The Descope project has no tenant named \"${var.descope_tenant_names.acme}\"; create it, or set descope_tenant_names.acme to the tenant's name."
    }
  }
}
