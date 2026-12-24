terraform {
  # for_each import blocks, import IDs from expressions and removed blocks.
  required_version = ">= 1.9"

  cloud {
    organization = "jamescrowley321"

    # Tag-based selection so one config maps to per-environment workspaces
    # (identity-stack-dev, identity-stack-prod). Pick the target at run time:
    #   TF_WORKSPACE=identity-stack-dev terraform plan -var-file=environments/dev.tfvars
    # The existing identity-stack-dev workspace must carry both tags in TFC;
    # this is an add-tags operation — the workspace is not renamed and state is
    # not moved.
    workspaces {
      tags = ["identity-stack", "descope"]
    }
  }

  required_providers {
    # The official provider. Until 2026-12 this root used the fork
    # jamescrowley321/descope; the move is recorded in PROVIDERS.md.
    descope = {
      source  = "descope/descope"
      version = "~> 1.5"
    }
    github = {
      source  = "integrations/github"
      version = "~> 6.0"
    }
    # Management-API lookups (lookups.tf): the official descope provider has
    # no data sources.
    external = {
      source  = "hashicorp/external"
      version = "~> 2.3"
    }
  }
}

# Authenticates with the DESCOPE_MANAGEMENT_KEY environment variable (and
# DESCOPE_BASE_URL, if set), which the lookups in lookups.tf read too, so the
# provider and the lookups cannot disagree about which key or host they use.
# The official provider takes no project_id (it is deprecated and ignored
# there): every project-scoped resource names its project with its own
# project_id.
provider "descope" {}

provider "github" {
  owner = "jamescrowley321"
}
