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
  description = "Tenant ID for Acme Corp"
  value       = var.descope_tenant_acme_id
}

output "tenant_globex_id" {
  description = "Tenant ID for Globex Inc"
  value       = var.descope_tenant_globex_id
}
