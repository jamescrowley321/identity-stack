# descope_project_id is required — pass via -var or TF_VAR_descope_project_id

descope_project_name     = "identity-stack"
session_token_expiration = "10 minutes"
refresh_token_expiration = "4 weeks"
enable_inactivity        = true
inactivity_time          = "30 minutes"

# Tenants are managed outside Terraform (see tenants.tf). A prod project has no
# tenants yet: create them in Descope, then set their IDs here and in the
# prod workspace.
# descope_tenant_acme_id   = "T..."
# descope_tenant_globex_id = "T..."
