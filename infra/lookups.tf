# Live lookups against the Descope management API.
#
# The official descope/descope provider has no data sources (none as of
# v1.5.0), so this root reads what it needs to know about the live project with
# hashicorp/http instead of hard-coding it:
#
#   - permission and role IDs, which Descope assigns and the import blocks in
#     rbac.tf need (`<project_id>/<id>`);
#   - tenant IDs, looked up by tenant name, because the official provider has
#     no tenant resource (see tenants.tf);
#   - the live session settings, which the check at the bottom of this file
#     compares with the configured ones.
#
# Every lookup runs at plan time, for whichever project descope_project_id
# names, so the same configuration serves the dev and prod workspaces. The
# endpoints are the ones the Descope Go SDK uses: GET /v1/mgmt/permission/all,
# /v1/mgmt/role/all, /v1/mgmt/tenant/all and /v1/mgmt/project/settings, with
# `Authorization: Bearer <project_id>:<management_key>`.

variable "descope_management_key" {
  description = <<-EOT
    Descope management key the operator runs this root with. Authenticates both
    the descope provider and the management-API lookups in lookups.tf. Never
    written anywhere: the DESCOPE_MANAGEMENT_KEY GitHub secret comes from
    descope_management_key.ci_e2e, a separate Terraform-owned key.
    No default: an empty key would only fail later, with a 401.
  EOT
  type        = string
  sensitive   = true

  validation {
    condition     = length(trimspace(var.descope_management_key)) > 0
    error_message = "descope_management_key must not be empty: set it as a sensitive workspace variable or TF_VAR_descope_management_key."
  }
}

variable "descope_base_url" {
  description = "Descope API base URL. Empty derives it from the project ID the way the Descope SDKs do (a regional host for 32-character project IDs, otherwise https://api.descope.com)."
  type        = string
  default     = ""
}

locals {
  descope_api_url = (
    var.descope_base_url != "" ? trimsuffix(var.descope_base_url, "/") :
    length(var.descope_project_id) >= 32 ? "https://api.${substr(var.descope_project_id, 1, 4)}.descope.com" :
    "https://api.descope.com"
  )

  descope_api_headers = {
    Accept        = "application/json"
    Authorization = "Bearer ${var.descope_project_id}:${var.descope_management_key}"
  }
}

data "http" "descope_permissions" {
  url             = "${local.descope_api_url}/v1/mgmt/permission/all"
  request_headers = local.descope_api_headers

  lifecycle {
    postcondition {
      condition     = self.status_code == 200
      error_message = "Descope permission lookup returned HTTP ${self.status_code}; check descope_project_id and descope_management_key."
    }
  }
}

data "http" "descope_roles" {
  url             = "${local.descope_api_url}/v1/mgmt/role/all"
  request_headers = local.descope_api_headers

  lifecycle {
    postcondition {
      condition     = self.status_code == 200
      error_message = "Descope role lookup returned HTTP ${self.status_code}; check descope_project_id and descope_management_key."
    }
  }
}

data "http" "descope_tenants" {
  url             = "${local.descope_api_url}/v1/mgmt/tenant/all"
  request_headers = local.descope_api_headers

  lifecycle {
    postcondition {
      condition     = self.status_code == 200
      error_message = "Descope tenant lookup returned HTTP ${self.status_code}; check descope_project_id and descope_management_key."
    }
  }
}

data "http" "descope_session_settings" {
  url             = "${local.descope_api_url}/v1/mgmt/project/settings"
  request_headers = local.descope_api_headers

  lifecycle {
    postcondition {
      condition     = self.status_code == 200
      error_message = "Descope project settings lookup returned HTTP ${self.status_code}; check descope_project_id and descope_management_key."
    }
  }
}

locals {
  # name => server-assigned ID. A duplicate name fails the plan with
  # "Duplicate object key" rather than picking one of the two.
  descope_live_permission_ids = {
    for p in try(jsondecode(data.http.descope_permissions.response_body).permissions, []) :
    p.name => p.id if try(p.id, "") != ""
  }

  # Project-level roles only: a tenant-scoped role can share a name with one.
  descope_live_role_ids = {
    for r in try(jsondecode(data.http.descope_roles.response_body).roles, []) :
    r.name => r.id if try(r.id, "") != "" && try(r.tenantId, "") == ""
  }

  descope_live_tenant_ids = {
    for t in try(jsondecode(data.http.descope_tenants.response_body).tenants, []) :
    t.name => t.id
  }

  descope_live_session_settings = try(jsondecode(data.http.descope_session_settings.response_body), {})
}

# Session settings: configured versus live.
#
# The session settings in project.tf are adopted by import, so they have to
# match the live project or the first apply silently changes it. This check
# reads the live values and names every attribute that differs, as a warning on
# the plan. A deliberate change shows up here too, as the difference it is.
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

  # Missing live values read as the provider's defaults, as the provider does.
  descope_session_live = merge(
    {
      for attr, d in local.descope_session_durations : attr => tostring(
        try(
          local.descope_live_session_settings[d.key] *
          local.descope_duration_unit_seconds[trimsuffix(local.descope_live_session_settings["${d.key}Unit"], "s")],
          tonumber(split(" ", d.default)[0]) * local.descope_duration_unit_seconds[trimsuffix(split(" ", d.default)[1], "s")]
        )
      )
    },
    {
      refresh_token_rotation                 = tostring(try(local.descope_live_session_settings.rotateJwt, false))
      enable_inactivity                      = tostring(try(local.descope_live_session_settings.enableInactivity, false))
      trusted_device_extend_on_trusted_login = tostring(try(local.descope_live_session_settings.trustedDeviceExtendOnTrustedLogin, false))
      refresh_token_response_method          = try(local.descope_response_methods[local.descope_live_session_settings.refreshTokenResponseMethod], "")
      session_token_response_method          = try(local.descope_response_methods[local.descope_live_session_settings.sessionTokenResponseMethod], "")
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

check "descope_session_settings_match_live" {
  assert {
    condition     = length(local.descope_session_drift) == 0
    error_message = "descope_session_settings.main differs from the live project in: ${join(", ", local.descope_session_drift)}. Applying will change these live values; if that is not intended, set them in project.tf to the live values."
  }
}
