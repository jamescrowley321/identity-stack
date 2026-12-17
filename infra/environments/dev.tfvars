# descope_project_id is required — pass via -var or TF_VAR_descope_project_id

descope_project_name     = "identity-stack-dev"
session_token_expiration = "10 minutes"
refresh_token_expiration = "4 weeks"
enable_inactivity        = true
inactivity_time          = "30 minutes"

# Tenants are managed outside Terraform (see tenants.tf). Their IDs are looked
# up by name in the live project; descope_tenant_names defaults to the dev
# project's names, "Acme Corp" and "Globex Inc".
