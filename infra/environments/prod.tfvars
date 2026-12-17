# descope_project_id is required — pass via -var or TF_VAR_descope_project_id

descope_project_name     = "identity-stack"
session_token_expiration = "10 minutes"
refresh_token_expiration = "4 weeks"
enable_inactivity        = true
inactivity_time          = "30 minutes"

# Tenants are managed outside Terraform (see tenants.tf). A prod project has no
# tenants yet: create them in Descope. Their IDs are looked up by name; set
# descope_tenant_names only if the prod tenants are named differently from
# "Acme Corp" and "Globex Inc".

# The first plan against a prod project with no permissions or roles yet needs
# descope_new_project = true (lookups.tf), and, since a new project's session
# settings are the provider defaults that project.tf changes,
# descope_session_settings_allow_drift = true (project.tf). The two are kept
# separate on purpose: each waives one guard. Unset both once the first apply
# has run.
