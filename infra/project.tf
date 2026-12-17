# Import the existing Descope project so Terraform manages it without
# creating a duplicate (Descope licensing limits the number of projects).
#
# After the shared project is created, set the project ID:
#   terraform apply -var descope_project_id=P3xxx...

variable "descope_project_id" {
  description = "ID of the shared Descope project (from py-identity-model Terraform)"
  type        = string

  validation {
    condition     = length(trimspace(var.descope_project_id)) > 0
    error_message = "descope_project_id must not be empty — set it via TF_VAR_descope_project_id or a workspace variable."
  }

  # It becomes part of the API host name in the lookup (scripts/descope_lookup.py).
  validation {
    condition     = can(regex("^P[A-Za-z0-9]+$", var.descope_project_id))
    error_message = "descope_project_id must be a Descope project ID: 'P' followed by letters and digits."
  }
}

import {
  to = descope_project.main
  id = var.descope_project_id
}

resource "descope_project" "main" {
  name = var.descope_project_name

  # deletion_protection is left unset on purpose: the official provider then
  # protects the project by default, and the upgraded state also holds null, so
  # the plan shows no change. Setting it to true would plan an update that only
  # writes state.
  lifecycle {
    prevent_destroy = true
  }
}

# Session settings. The fork managed these as descope_project.project_settings;
# the official provider moved them to this singleton resource, and its state
# upgrader drops project_settings from descope_project, so they are imported
# here (import ID = project ID).
#
# Every attribute is set, not only the ones this repository chose, because each
# has a provider default and an unset attribute would plan a change from the
# live value to that default. The values not taken from variables are the live
# ones read from the workspace state on 2026-12-05 (fork provider v1.2.2, state
# serial 5); trusted_device_extend_on_trusted_login was not in that state and
# is the provider default. None of them is trusted on that basis alone: the
# precondition below compares every one of them with the live project on each
# plan, names any that differ, and refuses to plan unless the drift is
# explicitly allowed (descope_session_settings_allow_drift, lookups.tf).
import {
  to = descope_session_settings.main
  id = var.descope_project_id
}

locals {
  descope_session_settings = {
    refresh_token_rotation              = true
    session_token_expiration            = var.session_token_expiration
    refresh_token_expiration            = var.refresh_token_expiration
    access_key_session_token_expiration = "3 minutes"
    enable_inactivity                   = var.enable_inactivity
    inactivity_time                     = var.inactivity_time

    refresh_token_response_method          = "response_body"
    refresh_token_cookie_policy            = "none"
    refresh_token_cookie_domain            = ""
    session_token_response_method          = "response_body"
    session_token_cookie_policy            = "none"
    session_token_cookie_domain            = ""
    step_up_token_expiration               = "10 minutes"
    trusted_device_token_expiration        = "365 days"
    trusted_device_extend_on_trusted_login = false
    user_jwt_template                      = ""
    access_key_jwt_template                = ""
  }
}

resource "descope_session_settings" "main" {
  project_id = descope_project.main.id

  lifecycle {
    # A new project's live settings are the provider defaults, which this
    # configuration changes on purpose, so descope_new_project waives the
    # check as well.
    precondition {
      condition     = var.descope_session_settings_allow_drift || var.descope_new_project || length(local.descope_session_drift) == 0
      error_message = "descope_session_settings.main differs from the live project in: ${join(", ", local.descope_session_drift)}. Applying would change these live values. Set them in project.tf to the live values, or, to change them on purpose, plan with descope_session_settings_allow_drift = true."
    }
  }

  refresh_token_rotation              = local.descope_session_settings.refresh_token_rotation
  session_token_expiration            = local.descope_session_settings.session_token_expiration
  refresh_token_expiration            = local.descope_session_settings.refresh_token_expiration
  access_key_session_token_expiration = local.descope_session_settings.access_key_session_token_expiration
  enable_inactivity                   = local.descope_session_settings.enable_inactivity
  inactivity_time                     = local.descope_session_settings.inactivity_time

  refresh_token_response_method          = local.descope_session_settings.refresh_token_response_method
  refresh_token_cookie_policy            = local.descope_session_settings.refresh_token_cookie_policy
  refresh_token_cookie_domain            = local.descope_session_settings.refresh_token_cookie_domain
  session_token_response_method          = local.descope_session_settings.session_token_response_method
  session_token_cookie_policy            = local.descope_session_settings.session_token_cookie_policy
  session_token_cookie_domain            = local.descope_session_settings.session_token_cookie_domain
  step_up_token_expiration               = local.descope_session_settings.step_up_token_expiration
  trusted_device_token_expiration        = local.descope_session_settings.trusted_device_token_expiration
  trusted_device_extend_on_trusted_login = local.descope_session_settings.trusted_device_extend_on_trusted_login
  user_jwt_template                      = local.descope_session_settings.user_jwt_template
  access_key_jwt_template                = local.descope_session_settings.access_key_jwt_template
}
