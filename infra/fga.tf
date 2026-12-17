# FGA Authorization Schema
# Defines the document access control model using Descope's AuthZ DSL.
# Relations: owner, editor, viewer (with inheritance).
# Permissions: can_view, can_edit, can_delete derived from relations.

# Descope strips the trailing newline from the schema it stores, so a heredoc
# (which always ends in one) never matches what the API reads back. Without
# chomp() every plan reports `descope_fga_schema.main` as changed and every
# apply is a no-op that "succeeds" — a permanent diff that would camouflage a
# real schema wipe, which is exactly the failure this resource has hit before.
#
# Imported (import ID = project ID): the official provider keeps FGA state in a
# different shape from the fork's, so the fork's state entry is removed with
# `terraform state rm` during the provider migration and adopted again here.
# Creating this resource without an import would overwrite the live schema,
# so it is imported whenever the lookup finds a non-empty one; a project whose
# schema the API reports as empty (a new prod project) plans a create instead
# of failing the import. A response the lookup cannot read fails the plan.
import {
  for_each = local.descope_live_fga_schema ? toset([var.descope_project_id]) : toset([])
  to       = descope_fga_schema.main
  id       = each.value
}

resource "descope_fga_schema" "main" {
  project_id = descope_project.main.id

  schema = chomp(<<-EOT
model AuthZ 1.0

type user

type document
  relation owner: user
  relation editor: user
  relation viewer: user
  permission can_view: viewer | editor | owner
  permission can_edit: editor | owner
  permission can_delete: owner
EOT
  )
}
