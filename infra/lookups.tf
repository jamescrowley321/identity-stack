# Live lookups against the Descope management API.
#
# The official descope/descope provider has no data sources (none as of
# v1.5.0), so this root reads what it needs to know about the live project
# through scripts/descope_lookup.py instead of hard-coding it:
#
#   - permission and role IDs, which Descope assigns and the import blocks in
#     rbac.tf need (`<project_id>/<id>`);
#   - tenant IDs, looked up by tenant name, because the official provider has
#     no tenant resource (see tenants.tf);
#   - the live session settings, which the precondition on
#     descope_session_settings.main (project.tf) compares with the configured
#     ones.
#
# Every lookup runs at plan time, for whichever project descope_project_id
# names, so the same configuration serves the dev and prod workspaces.
#
# Why data.external and not hashicorp/http: Terraform stores a data source's
# arguments and result in state. An http data source would put the management
# key (in its request headers) and whole API responses there. The script reads
# DESCOPE_MANAGEMENT_KEY from the environment, the variable the descope
# provider itself reads, and returns only IDs and an allowlisted set of session
# values. It fails the plan on an HTTP error, an unexpected body or a duplicate
# permission or role name, rather than returning empty maps that would plan
# every live object as a create. Tenants are only looked up for the names in
# descope_tenant_names; tenants.tf decides what a missing or duplicate name
# means. It needs python3 on the runner; this workspace's runs have had it
# (the expired-token local-exec this root used to run piped curl into python3).
data "external" "descope" {
  program = ["python3", "${path.module}/scripts/descope_lookup.py"]
  query = {
    project_id = var.descope_project_id
    # Only these tenants are returned, and only a duplicate among them fails.
    tenant_names = jsonencode(values(var.descope_tenant_names))
    new_project  = tostring(var.descope_new_project)
  }
}

variable "descope_new_project" {
  description = <<-EOT
    Set to true only for the first plan against a Descope project that has no
    permissions or roles yet. Otherwise an empty permission or role lookup
    fails the plan, because reading it as empty would plan creates over a live
    project's objects if the API answered wrongly.
    It also waives the session-settings drift precondition (project.tf), as a
    new project's default settings are what this configuration changes.
  EOT
  type        = bool
  default     = false
}

locals {
  descope_live_permission_ids   = jsondecode(data.external.descope.result.permissions)
  descope_live_role_ids         = jsondecode(data.external.descope.result.roles)
  descope_live_tenant_ids       = jsondecode(data.external.descope.result.tenants)
  descope_live_session_settings = jsondecode(data.external.descope.result.session_settings)
  descope_live_fga_schema       = data.external.descope.result.fga_schema_present == "true"
}

# Session settings: configured versus live.
#
# The session settings in project.tf are adopted by import, so they have to
# match the live project or the first apply silently changes it. The
# precondition on descope_session_settings.main (project.tf) reads the live
# values, names every attribute that differs, and refuses to plan unless
# descope_session_settings_allow_drift is set for a deliberate change.
locals {
  descope_duration_unit_seconds = {
    second = 1
    minute = 60
    hour   = 3600
    day    = 86400
    week   = 604800
  }

  # Durations are compared in seconds: "1 week" and "7 days" are the same value.
  descope_session_durations = {
    refresh_token_expiration            = { key = "refreshTokenExpiration", default = "4 weeks" }
    session_token_expiration            = { key = "sessionTokenExpiration", default = "10 minutes" }
    step_up_token_expiration            = { key = "stepupTokenExpiration", default = "10 minutes" }
    trusted_device_token_expiration     = { key = "trustedDeviceTokenExpiration", default = "365 days" }
    access_key_session_token_expiration = { key = "keySessionTokenExpiration", default = "10 minutes" }
    inactivity_time                     = { key = "inactivityTime", default = "12 minutes" }
  }

  descope_response_methods = { cookie = "cookies", onBody = "response_body" }

  descope_session_configured = merge(
    {
      for attr, d in local.descope_session_durations : attr => tostring(
        tonumber(split(" ", local.descope_session_settings[attr])[0]) *
        local.descope_duration_unit_seconds[trimsuffix(split(" ", local.descope_session_settings[attr])[1], "s")]
      )
    },
    {
      refresh_token_rotation                 = tostring(local.descope_session_settings.refresh_token_rotation)
      enable_inactivity                      = tostring(local.descope_session_settings.enable_inactivity)
      trusted_device_extend_on_trusted_login = tostring(local.descope_session_settings.trusted_device_extend_on_trusted_login)
      refresh_token_response_method          = local.descope_session_settings.refresh_token_response_method
      session_token_response_method          = local.descope_session_settings.session_token_response_method
      refresh_token_cookie_policy            = local.descope_session_settings.refresh_token_cookie_policy
      session_token_cookie_policy            = local.descope_session_settings.session_token_cookie_policy
      refresh_token_cookie_domain            = local.descope_session_settings.refresh_token_cookie_domain
      session_token_cookie_domain            = local.descope_session_settings.session_token_cookie_domain
      user_jwt_template                      = local.descope_session_settings.user_jwt_template
      access_key_jwt_template                = local.descope_session_settings.access_key_jwt_template
    },
  )

  # A live value that is missing (or has no unit; the lookup leaves those out)
  # reads as the provider's default, as the provider itself does. One that is
  # present but cannot be parsed (an unknown unit, a non-number) reads as
  # "unparseable", which never matches a configured value: the precondition
  # reports it rather than assuming the default.
  descope_session_live = merge(
    {
      for attr, d in local.descope_session_durations : attr => (
        contains(keys(local.descope_live_session_settings), d.key)
        ? try(
          tostring(
            local.descope_live_session_settings[d.key] *
            local.descope_duration_unit_seconds[trimsuffix(local.descope_live_session_settings["${d.key}Unit"], "s")]
          ),
          "unparseable"
        )
        : tostring(tonumber(split(" ", d.default)[0]) * local.descope_duration_unit_seconds[trimsuffix(split(" ", d.default)[1], "s")])
      )
    },
    {
      refresh_token_rotation                 = tostring(try(local.descope_live_session_settings.rotateJwt, false))
      enable_inactivity                      = tostring(try(local.descope_live_session_settings.enableInactivity, false))
      trusted_device_extend_on_trusted_login = tostring(try(local.descope_live_session_settings.trustedDeviceExtendOnTrustedLogin, false))
      refresh_token_response_method          = lookup(local.descope_response_methods, try(coalesce(local.descope_live_session_settings.refreshTokenResponseMethod, "onBody"), "onBody"), "unparseable")
      session_token_response_method          = lookup(local.descope_response_methods, try(coalesce(local.descope_live_session_settings.sessionTokenResponseMethod, "onBody"), "onBody"), "unparseable")
      refresh_token_cookie_policy            = try(coalesce(local.descope_live_session_settings.refreshTokenCookiePolicy, "none"), "none")
      session_token_cookie_policy            = try(coalesce(local.descope_live_session_settings.sessionTokenCookiePolicy, "none"), "none")
      refresh_token_cookie_domain            = try(local.descope_live_session_settings.refreshTokenCookieDomain, "")
      session_token_cookie_domain            = try(local.descope_live_session_settings.sessionTokenCookieDomain, "")
      user_jwt_template                      = try(local.descope_live_session_settings.userTemplateId, "")
      access_key_jwt_template                = try(local.descope_live_session_settings.keyTemplateId, "")
    },
  )

  descope_session_drift = sort([
    for attr, want in local.descope_session_configured : attr
    if want != local.descope_session_live[attr]
  ])
}

variable "descope_session_settings_allow_drift" {
  description = <<-EOT
    Allow a plan whose session settings differ from the live project. Off by
    default: descope_session_settings.main then refuses to plan, so an apply
    (an unattended one included) can never quietly overwrite a live session
    setting. Set it to true for the one run that changes them on purpose.
  EOT
  type        = bool
  default     = false
}
