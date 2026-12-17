# Tenants are managed outside Terraform.
#
# The official descope/descope provider has no descope_tenant resource (none as
# of v1.5.0, released 2026-12-07; the upstream pull requests that would have
# added one, descope/terraform-provider-descope#344 and #487, were both closed
# unmerged, on 2026-12-02 and 2026-11-26). The
# two tenants this root used to create, Acme Corp and Globex Inc, stay in
# Descope untouched; this root now looks their IDs up by name (lookups.tf).
# Change a tenant in the Descope console or through the management API.
#
# These removed blocks record that the tenants left Terraform without being
# destroyed. They do not do the removal on their own: the official provider
# cannot read descope_tenant state at all ("no schema available"), so both
# addresses have to be taken out of the state with `terraform state rm` before
# the first plan with this provider. That is a step of the migration runbook in
# the pull request that made this change. With the addresses gone from the
# state, these blocks are no-ops.
removed {
  from = descope_tenant.acme

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_tenant.globex

  lifecycle {
    destroy = false
  }
}

# Tenant IDs are looked up by tenant name in the live project, never written
# down: Descope assigns them, and they differ per project.
#
# Trust: a name is only as good as who can create tenants. A name that no
# tenant or several tenants carry gives a null ID, which only blocks the first
# bind of the acme_api key (access_key.tf says which case); it cannot tell an
# operator's "Acme Corp" from one an application admin created first
# (POST /tenants). So the name is used once: descope_access_key.acme_api pins
# its tenant after the first apply, E2E_TEST_TENANT_ID follows that binding,
# and a check warns if the name later resolves to a different tenant, or to
# none or several (access_key.tf). Before the first apply against a new
# project, check the tenant_acme_id output.
variable "descope_tenant_names" {
  description = "Names of the tenants this root scopes keys and secrets to, as they are named in the Descope project. Their IDs are looked up by these names."
  type = object({
    acme   = string
    globex = string
  })
  default = {
    acme   = "Acme Corp"
    globex = "Globex Inc"
  }
}

locals {
  # How many live tenants carry each name: 0 (missing), 1, or more (ambiguous).
  descope_tenant_id_candidates = {
    for k, name in var.descope_tenant_names : k => lookup(local.descope_live_tenant_ids, name, [])
  }

  # The ID when exactly one tenant has the name, otherwise null. A null only
  # blocks creating the acme_api key (github.tf names the reason); once the key
  # is bound, the binding is pinned and the name is only cross-checked.
  descope_tenant_ids = {
    for k, ids in local.descope_tenant_id_candidates : k => length(ids) == 1 ? ids[0] : null
  }
}
