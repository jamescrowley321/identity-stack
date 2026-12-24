# Permissions and roles.
#
# Keyed by name, which is how Descope identifies them to people and how a role
# lists its permissions. Descope also assigns each one an ID; this root never
# writes one down. The import blocks below look the IDs up by name at plan
# time (lookups.tf).

locals {
  descope_permissions = {
    "projects.create"     = "Create new projects/tenants"
    "projects.read"       = "View projects and their settings"
    "projects.update"     = "Update project settings"
    "projects.delete"     = "Delete projects"
    "members.invite"      = "Invite new members to a tenant"
    "members.remove"      = "Remove members from a tenant"
    "members.update_role" = "Change a member's role within a tenant"
    "documents.read"      = "View documents and resources"
    "documents.write"     = "Create and edit documents and resources"
    "documents.delete"    = "Delete documents and resources"
    "settings.manage"     = "Manage tenant settings and configuration"
    "billing.manage"      = "Manage billing and subscription settings"
  }

  descope_roles = {
    owner = {
      description = "Full access including billing"
      permissions = [
        "projects.create",
        "projects.read",
        "projects.update",
        "projects.delete",
        "members.invite",
        "members.remove",
        "members.update_role",
        "documents.read",
        "documents.write",
        "documents.delete",
        "settings.manage",
        "billing.manage",
      ]
    }
    admin = {
      description = "Full access except billing"
      permissions = [
        "projects.create",
        "projects.read",
        "projects.update",
        "projects.delete",
        "members.invite",
        "members.remove",
        "members.update_role",
        "documents.read",
        "documents.write",
        "documents.delete",
        "settings.manage",
      ]
    }
    member = {
      description = "Standard team member with read/write access"
      permissions = [
        "projects.read",
        "projects.update",
        "members.invite",
        "documents.read",
        "documents.write",
      ]
    }
    viewer = {
      description = "Read-only access"
      permissions = [
        "projects.read",
        "documents.read",
      ]
    }
  }
}

resource "descope_permission" "this" {
  for_each = local.descope_permissions

  project_id  = descope_project.main.id
  name        = each.key
  description = each.value
}

resource "descope_role" "this" {
  for_each = local.descope_roles

  project_id  = descope_project.main.id
  name        = each.key
  description = each.value.description
  permissions = [for p in each.value.permissions : descope_permission.this[p].name]
}

# Adoption of the live roles and permissions.
#
# The fork stored a role's or permission's name as its ID; the official
# provider uses the ID Descope assigns, imports with `<project_id>/<id>`, and
# cannot read the fork's state for these resources. So the migration runbook
# removes the fork's addresses from the state with `terraform state rm`, and
# these blocks adopt the same live objects again: nothing is created or deleted
# in Descope.
#
# Only names the lookup finds are imported. A permission or role the project
# does not have yet (a new prod project, say) is planned as a create instead of
# failing the plan with "Cannot import non-existent remote object". Once one is
# in the state with the same ID, its import block is a no-op.
import {
  for_each = {
    for name in keys(local.descope_permissions) : name => local.descope_live_permission_ids[name]
    if contains(keys(local.descope_live_permission_ids), name)
  }
  to = descope_permission.this[each.key]
  id = "${var.descope_project_id}/${each.value}"
}

import {
  for_each = {
    for name in keys(local.descope_roles) : name => local.descope_live_role_ids[name]
    if contains(keys(local.descope_live_role_ids), name)
  }
  to = descope_role.this[each.key]
  id = "${var.descope_project_id}/${each.value}"
}

# The fork's addresses for the same objects. Runbook step 6 takes them out of
# the state with `terraform state rm` (the official provider cannot decode
# them). These blocks record that they left without being destroyed, so a plan
# never deletes a live permission or role that the imports above adopt; once
# the addresses are gone from the state, they are no-ops.

removed {
  from = descope_permission.projects_create

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_permission.projects_read

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_permission.projects_update

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_permission.projects_delete

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_permission.members_invite

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_permission.members_remove

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_permission.members_update_role

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_permission.documents_read

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_permission.documents_write

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_permission.documents_delete

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_permission.settings_manage

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_permission.billing_manage

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_role.owner

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_role.admin

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_role.member

  lifecycle {
    destroy = false
  }
}

removed {
  from = descope_role.viewer

  lifecycle {
    destroy = false
  }
}
