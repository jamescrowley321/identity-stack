# Permissions
# Organized by resource domain: projects, members, documents, settings, billing

resource "descope_permission" "projects_create" {
  project_id  = descope_project.main.id
  name        = "projects.create"
  description = "Create new projects/tenants"
}

resource "descope_permission" "projects_read" {
  project_id  = descope_project.main.id
  name        = "projects.read"
  description = "View projects and their settings"
}

resource "descope_permission" "projects_update" {
  project_id  = descope_project.main.id
  name        = "projects.update"
  description = "Update project settings"
}

resource "descope_permission" "projects_delete" {
  project_id  = descope_project.main.id
  name        = "projects.delete"
  description = "Delete projects"
}

resource "descope_permission" "members_invite" {
  project_id  = descope_project.main.id
  name        = "members.invite"
  description = "Invite new members to a tenant"
}

resource "descope_permission" "members_remove" {
  project_id  = descope_project.main.id
  name        = "members.remove"
  description = "Remove members from a tenant"
}

resource "descope_permission" "members_update_role" {
  project_id  = descope_project.main.id
  name        = "members.update_role"
  description = "Change a member's role within a tenant"
}

resource "descope_permission" "documents_read" {
  project_id  = descope_project.main.id
  name        = "documents.read"
  description = "View documents and resources"
}

resource "descope_permission" "documents_write" {
  project_id  = descope_project.main.id
  name        = "documents.write"
  description = "Create and edit documents and resources"
}

resource "descope_permission" "documents_delete" {
  project_id  = descope_project.main.id
  name        = "documents.delete"
  description = "Delete documents and resources"
}

resource "descope_permission" "settings_manage" {
  project_id  = descope_project.main.id
  name        = "settings.manage"
  description = "Manage tenant settings and configuration"
}

resource "descope_permission" "billing_manage" {
  project_id  = descope_project.main.id
  name        = "billing.manage"
  description = "Manage billing and subscription settings"
}

# Roles
# Each role includes a curated set of permissions.

resource "descope_role" "owner" {
  project_id  = descope_project.main.id
  name        = "owner"
  description = "Full access including billing"

  permissions = [
    descope_permission.projects_create.name,
    descope_permission.projects_read.name,
    descope_permission.projects_update.name,
    descope_permission.projects_delete.name,
    descope_permission.members_invite.name,
    descope_permission.members_remove.name,
    descope_permission.members_update_role.name,
    descope_permission.documents_read.name,
    descope_permission.documents_write.name,
    descope_permission.documents_delete.name,
    descope_permission.settings_manage.name,
    descope_permission.billing_manage.name,
  ]
}

resource "descope_role" "admin" {
  project_id  = descope_project.main.id
  name        = "admin"
  description = "Full access except billing"

  permissions = [
    descope_permission.projects_create.name,
    descope_permission.projects_read.name,
    descope_permission.projects_update.name,
    descope_permission.projects_delete.name,
    descope_permission.members_invite.name,
    descope_permission.members_remove.name,
    descope_permission.members_update_role.name,
    descope_permission.documents_read.name,
    descope_permission.documents_write.name,
    descope_permission.documents_delete.name,
    descope_permission.settings_manage.name,
  ]
}

resource "descope_role" "member" {
  project_id  = descope_project.main.id
  name        = "member"
  description = "Standard team member with read/write access"

  permissions = [
    descope_permission.projects_read.name,
    descope_permission.projects_update.name,
    descope_permission.members_invite.name,
    descope_permission.documents_read.name,
    descope_permission.documents_write.name,
  ]
}

resource "descope_role" "viewer" {
  project_id  = descope_project.main.id
  name        = "viewer"
  description = "Read-only access"

  permissions = [
    descope_permission.projects_read.name,
    descope_permission.documents_read.name,
  ]
}

# Adoption of the live roles and permissions.
#
# The fork stored a role's or permission's name as its ID; the official
# provider uses the ID Descope assigns, imports with `<project_id>/<id>`, and
# cannot read the fork's state for these resources. So the migration runbook
# removes these 16 addresses from the state with `terraform state rm`, and
# these import blocks adopt the same live objects again: nothing is created or
# deleted in Descope.
#
# The server-assigned IDs are looked up by name with the management API
# (GET /v1/mgmt/permission/all, GET /v1/mgmt/role/all) as a runbook step, and
# filled in below before the first plan. A placeholder left in place fails the
# plan with "Cannot import non-existent remote object"; it cannot create or
# replace anything.
locals {
  descope_permission_ids = {
    projects_create     = "REPLACE_WITH_ID" # projects.create
    projects_read       = "REPLACE_WITH_ID" # projects.read
    projects_update     = "REPLACE_WITH_ID" # projects.update
    projects_delete     = "REPLACE_WITH_ID" # projects.delete
    members_invite      = "REPLACE_WITH_ID" # members.invite
    members_remove      = "REPLACE_WITH_ID" # members.remove
    members_update_role = "REPLACE_WITH_ID" # members.update_role
    documents_read      = "REPLACE_WITH_ID" # documents.read
    documents_write     = "REPLACE_WITH_ID" # documents.write
    documents_delete    = "REPLACE_WITH_ID" # documents.delete
    settings_manage     = "REPLACE_WITH_ID" # settings.manage
    billing_manage      = "REPLACE_WITH_ID" # billing.manage
  }

  descope_role_ids = {
    owner  = "REPLACE_WITH_ID" # owner
    admin  = "REPLACE_WITH_ID" # admin
    member = "REPLACE_WITH_ID" # member
    viewer = "REPLACE_WITH_ID" # viewer
  }
}

import {
  to = descope_role.owner
  id = "${var.descope_project_id}/${local.descope_role_ids.owner}"
}

import {
  to = descope_role.admin
  id = "${var.descope_project_id}/${local.descope_role_ids.admin}"
}

import {
  to = descope_role.member
  id = "${var.descope_project_id}/${local.descope_role_ids.member}"
}

import {
  to = descope_role.viewer
  id = "${var.descope_project_id}/${local.descope_role_ids.viewer}"
}

import {
  to = descope_permission.projects_create
  id = "${var.descope_project_id}/${local.descope_permission_ids.projects_create}"
}

import {
  to = descope_permission.projects_read
  id = "${var.descope_project_id}/${local.descope_permission_ids.projects_read}"
}

import {
  to = descope_permission.projects_update
  id = "${var.descope_project_id}/${local.descope_permission_ids.projects_update}"
}

import {
  to = descope_permission.projects_delete
  id = "${var.descope_project_id}/${local.descope_permission_ids.projects_delete}"
}

import {
  to = descope_permission.members_invite
  id = "${var.descope_project_id}/${local.descope_permission_ids.members_invite}"
}

import {
  to = descope_permission.members_remove
  id = "${var.descope_project_id}/${local.descope_permission_ids.members_remove}"
}

import {
  to = descope_permission.members_update_role
  id = "${var.descope_project_id}/${local.descope_permission_ids.members_update_role}"
}

import {
  to = descope_permission.documents_read
  id = "${var.descope_project_id}/${local.descope_permission_ids.documents_read}"
}

import {
  to = descope_permission.documents_write
  id = "${var.descope_project_id}/${local.descope_permission_ids.documents_write}"
}

import {
  to = descope_permission.documents_delete
  id = "${var.descope_project_id}/${local.descope_permission_ids.documents_delete}"
}

import {
  to = descope_permission.settings_manage
  id = "${var.descope_project_id}/${local.descope_permission_ids.settings_manage}"
}

import {
  to = descope_permission.billing_manage
  id = "${var.descope_project_id}/${local.descope_permission_ids.billing_manage}"
}
