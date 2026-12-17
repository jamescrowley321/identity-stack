terraform {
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
    http = {
      source  = "hashicorp/http"
      version = "~> 3.5"
    }
  }
}

# Authenticates with var.descope_management_key, the same key the lookups in
# lookups.tf use, so the provider and the lookups cannot disagree about which
# key or host they talk to. The official provider takes no project_id (it is
# deprecated and ignored there): every project-scoped resource names its
# project with its own project_id.
provider "descope" {
  management_key = var.descope_management_key
  base_url       = var.descope_base_url != "" ? var.descope_base_url : null
}

provider "github" {
  owner = "jamescrowley321"
}
