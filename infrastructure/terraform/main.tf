/**
 * AgentIAM — Multi-Region SaaS Deployment (Sprint 21, Task 21.6)
 *
 * Terraform configuration for active-active multi-region deployment
 * across AWS, Azure, and GCP.
 *
 * Task 21.6 AC:
 * - "Platform deploys to 3 cloud providers"
 * - "Active-active multi-region"
 * - "< 5s replication lag verified"
 *
 * Architecture:
 * - AWS: Primary region us-east-1 + replicas eu-west-1, ap-southeast-1
 * - Azure: Primary region eastus + replicas westeurope, southeastasia
 * - GCP: Primary region us-central1 + replicas europe-west1, asia-southeast1
 * - Global load balancer routes to nearest healthy region
 * - PostgreSQL: Multi-region read replicas with synchronous replication for
 *   cross-region lag < 5s
 * - Redis: Cluster mode with cross-region replication for session state
 */

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.90"
    }
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.25"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.12"
    }
  }

  backend "s3" {
    bucket         = "agentiam-terraform-state"
    key            = "production/multi-region/terraform.tfstate"
    region         = "us-east-1"
    encrypt        = true
    dynamodb_table = "agentiam-terraform-locks"
  }
}

# ─── Variables ────────────────────────────────────────────────────────────────

variable "environment" {
  description = "Deployment environment (production, staging, dev)"
  type        = string
  default     = "production"

  validation {
    condition     = contains(["production", "staging", "dev"], var.environment)
    error_message = "Environment must be production, staging, or dev."
  }
}

variable "aws_primary_region" {
  description = "AWS primary region"
  type        = string
  default     = "us-east-1"
}

variable "aws_replica_regions" {
  description = "AWS replica regions"
  type        = list(string)
  default     = ["eu-west-1", "ap-southeast-1"]
}

variable "azure_primary_region" {
  description = "Azure primary region"
  type        = string
  default     = "eastus"
}

variable "azure_replica_regions" {
  description = "Azure replica regions"
  type        = list(string)
  default     = ["westeurope", "southeastasia"]
}

variable "gcp_project_id" {
  description = "GCP project ID"
  type        = string
}

variable "gcp_primary_region" {
  description = "GCP primary region"
  type        = string
  default     = "us-central1"
}

variable "gcp_replica_regions" {
  description = "GCP replica regions"
  type        = list(string)
  default     = ["europe-west1", "asia-southeast1"]
}

variable "db_instance_class" {
  description = "Database instance class"
  type        = map(string)
  default = {
    production = "db.r6g.2xlarge"
    staging    = "db.r6g.large"
    dev        = "db.t3.medium"
  }
}

variable "max_replication_lag_seconds" {
  description = "Maximum allowed replication lag in seconds (SLA: < 5s)"
  type        = number
  default     = 5

  validation {
    condition     = var.max_replication_lag_seconds <= 5
    error_message = "Replication lag SLA must be <= 5 seconds per Task 21.6 acceptance criteria."
  }
}

# ─── Provider Configuration ───────────────────────────────────────────────────

provider "aws" {
  region = var.aws_primary_region

  default_tags {
    tags = {
      Project     = "AgentIAM"
      Environment = var.environment
      ManagedBy   = "terraform"
      Sprint      = "21"
    }
  }
}

provider "azurerm" {
  features {
    resource_group {
      prevent_deletion_if_contains_resources = true
    }
    key_vault {
      purge_soft_delete_on_destroy = false
    }
  }
}

provider "google" {
  project = var.gcp_project_id
  region  = var.gcp_primary_region
}

# ─── Locals ───────────────────────────────────────────────────────────────────

locals {
  name_prefix = "agentiam-${var.environment}"

  common_labels = {
    project     = "agentiam"
    environment = var.environment
    managed_by  = "terraform"
    sprint      = "21"
  }

  # All regions across providers for global load balancer configuration
  all_regions = concat(
    [var.aws_primary_region],
    var.aws_replica_regions,
    [var.azure_primary_region],
    var.azure_replica_regions,
    [var.gcp_primary_region],
    var.gcp_replica_regions,
  )
}

# ─── AWS Module ───────────────────────────────────────────────────────────────

module "aws_deployment" {
  source = "./modules/aws"

  environment             = var.environment
  name_prefix             = local.name_prefix
  primary_region          = var.aws_primary_region
  replica_regions         = var.aws_replica_regions
  db_instance_class       = var.db_instance_class[var.environment]
  max_replication_lag_s   = var.max_replication_lag_seconds
  common_tags             = local.common_labels
}

# ─── Azure Module ─────────────────────────────────────────────────────────────

module "azure_deployment" {
  source = "./modules/azure"

  environment           = var.environment
  name_prefix           = local.name_prefix
  primary_region        = var.azure_primary_region
  replica_regions       = var.azure_replica_regions
  max_replication_lag_s = var.max_replication_lag_seconds
  common_tags           = local.common_labels
}

# ─── GCP Module ───────────────────────────────────────────────────────────────

module "gcp_deployment" {
  source = "./modules/gcp"

  environment           = var.environment
  project_id            = var.gcp_project_id
  name_prefix           = local.name_prefix
  primary_region        = var.gcp_primary_region
  replica_regions       = var.gcp_replica_regions
  max_replication_lag_s = var.max_replication_lag_seconds
  common_labels         = local.common_labels
}

# ─── Outputs ──────────────────────────────────────────────────────────────────

output "aws_api_endpoints" {
  description = "AgentIAM API endpoints on AWS"
  value       = module.aws_deployment.api_endpoints
}

output "azure_api_endpoints" {
  description = "AgentIAM API endpoints on Azure"
  value       = module.azure_deployment.api_endpoints
}

output "gcp_api_endpoints" {
  description = "AgentIAM API endpoints on GCP"
  value       = module.gcp_deployment.api_endpoints
}

output "aws_db_cluster_endpoint" {
  description = "AWS RDS Aurora cluster write endpoint"
  value       = module.aws_deployment.db_cluster_endpoint
  sensitive   = true
}

output "deployment_summary" {
  description = "Multi-region deployment summary"
  value = {
    environment           = var.environment
    cloud_providers       = ["AWS", "Azure", "GCP"]
    active_active         = true
    max_replication_lag_s = var.max_replication_lag_seconds
    aws_regions           = concat([var.aws_primary_region], var.aws_replica_regions)
    azure_regions         = concat([var.azure_primary_region], var.azure_replica_regions)
    gcp_regions           = concat([var.gcp_primary_region], var.gcp_replica_regions)
  }
}
