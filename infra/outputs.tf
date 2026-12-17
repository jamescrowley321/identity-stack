output "project_id" {
  description = "The Descope project ID"
  value       = descope_project.main.id
}

output "project_name" {
  description = "The Descope project name"
  value       = descope_project.main.name
}

output "integration_test_access_key_id" {
  description = "Access key ID for integration tests"
  value       = descope_access_key.integration_tests.client_id
}

output "integration_test_access_key_cleartext" {
  description = "Access key secret for integration tests (client_secret)"
  value       = descope_access_key.integration_tests.cleartext
  sensitive   = true
}

output "tenant_acme_id" {
  description = "Tenant ID for Acme Corp, looked up by name in the live project (null if the project has no such tenant)"
  value       = local.descope_tenant_ids.acme
}

output "tenant_globex_id" {
  description = "Tenant ID for Globex Inc, looked up by name in the live project (null if the project has no such tenant)"
  value       = local.descope_tenant_ids.globex
}

output "descope_permission_ids" {
  description = "Server-assigned ID of each managed permission, by name"
  value       = { for name, p in descope_permission.this : name => p.id }
}

output "descope_role_ids" {
  description = "Server-assigned ID of each managed role, by name"
  value       = { for name, r in descope_role.this : name => r.id }
}
