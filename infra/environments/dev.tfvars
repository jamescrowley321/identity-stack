# descope_project_id is required — pass via -var or TF_VAR_descope_project_id

descope_project_name     = "identity-stack-dev"
session_token_expiration = "10 minutes"
refresh_token_expiration = "4 weeks"
enable_inactivity        = true
inactivity_time          = "30 minutes"

# Tenants are managed outside Terraform (see tenants.tf). These are the live
# tenant IDs of the dev project, read from the workspace state on 2026-12-05.
# HCP Terraform does not read this file: the identity-stack-dev workspace needs
# the same two values as non-sensitive Terraform variables.
descope_tenant_acme_id   = "T3Bj8QOcyflY8V0bvSu1eEoHmjk6"
descope_tenant_globex_id = "T3Bj8QPflN8eNwPdMHmVwmw97rYm"
