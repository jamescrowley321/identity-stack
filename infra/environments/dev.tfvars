# descope_project_id is required — pass via -var or TF_VAR_descope_project_id

descope_project_name     = "identity-stack-dev"
session_token_expiration = "10 minutes"
refresh_token_expiration = "4 weeks"
enable_inactivity        = true
inactivity_time          = "30 minutes"

# Tenants are managed outside Terraform (see tenants.tf). Their IDs are looked
# up by name in the live project; descope_tenant_names defaults to the dev
# project's names, "Acme Corp" and "Globex Inc".
#
# The Acme key's first bind uses this ID rather than the name, so a look-alike
# "Acme Corp" tenant created first cannot take the key (tenants.tf). Read from
# the dev project's tenant list on 2026-12-20.
descope_acme_tenant_id = "T3Bj8QOcyflY8V0bvSu1eEoHmjk6"
