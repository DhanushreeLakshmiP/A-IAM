/**
 * AgentIAM GCP Module — Sprint 21, Task 21.6
 *
 * Deploys AgentIAM on GCP with:
 * - GKE Autopilot cluster (managed node pools, auto-scaling)
 * - Cloud SQL for PostgreSQL (HA with read replicas)
 * - Memorystore for Redis (Standard tier, replicated)
 * - Cloud Load Balancing for global traffic routing
 * - Cloud Monitoring alerts for replication lag SLA
 * - Workload Identity Federation for SPIFFE/WIMSE integration
 */

variable "environment" { type = string }
variable "project_id" { type = string }
variable "name_prefix" { type = string }
variable "primary_region" { type = string }
variable "replica_regions" { type = list(string) }
variable "max_replication_lag_s" { type = number }
variable "common_labels" { type = map(string) }

# ─── Enable Required APIs ─────────────────────────────────────────────────────

resource "google_project_service" "apis" {
  for_each = toset([
    "container.googleapis.com",
    "sqladmin.googleapis.com",
    "redis.googleapis.com",
    "secretmanager.googleapis.com",
    "cloudkms.googleapis.com",
    "monitoring.googleapis.com",
    "logging.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",  # Workload Identity Federation
  ])

  project = var.project_id
  service = each.value

  disable_on_destroy = false
}

# ─── VPC ──────────────────────────────────────────────────────────────────────

resource "google_compute_network" "main" {
  name                    = "${var.name_prefix}-vpc"
  project                 = var.project_id
  auto_create_subnetworks = false

  depends_on = [google_project_service.apis]
}

resource "google_compute_subnetwork" "gke" {
  name          = "${var.name_prefix}-gke-subnet"
  project       = var.project_id
  region        = var.primary_region
  network       = google_compute_network.main.id
  ip_cidr_range = "10.2.0.0/20"

  secondary_ip_range {
    range_name    = "pods"
    ip_cidr_range = "10.3.0.0/16"
  }

  secondary_ip_range {
    range_name    = "services"
    ip_cidr_range = "10.4.0.0/20"
  }

  private_ip_google_access = true
}

# ─── GKE Autopilot Cluster ────────────────────────────────────────────────────

resource "google_container_cluster" "main" {
  name     = "${var.name_prefix}-gke"
  project  = var.project_id
  location = var.primary_region

  enable_autopilot = true

  network    = google_compute_network.main.id
  subnetwork = google_compute_subnetwork.gke.id

  ip_allocation_policy {
    cluster_secondary_range_name  = "pods"
    services_secondary_range_name = "services"
  }

  # Workload Identity — enables SPIFFE-backed identity for pods
  workload_identity_config {
    workload_pool = "${var.project_id}.svc.id.goog"
  }

  # Private cluster — no public node IPs
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = false
    master_ipv4_cidr_block  = "172.16.0.0/28"
  }

  # Binary authorization (supply chain security)
  binary_authorization {
    evaluation_mode = "PROJECT_SINGLETON_POLICY_ENFORCE"
  }

  release_channel {
    channel = "REGULAR"
  }

  logging_service    = "logging.googleapis.com/kubernetes"
  monitoring_service = "monitoring.googleapis.com/kubernetes"

  resource_labels = var.common_labels

  depends_on = [google_project_service.apis]
}

# ─── Cloud SQL PostgreSQL (HA + Read Replicas) ────────────────────────────────

resource "google_sql_database_instance" "main" {
  name             = "${var.name_prefix}-pg"
  project          = var.project_id
  region           = var.primary_region
  database_version = "POSTGRES_15"

  settings {
    tier              = "db-custom-4-16384"  # 4 vCPU, 16 GB RAM
    availability_type = "REGIONAL"           # HA: primary + standby in different zones

    disk_autoresize       = true
    disk_autoresize_limit = 1000
    disk_size             = 100
    disk_type             = "PD_SSD"

    backup_configuration {
      enabled                        = true
      start_time                     = "03:00"
      point_in_time_recovery_enabled = true
      backup_retention_settings {
        retained_backups = 35
        retention_unit   = "COUNT"
      }
    }

    ip_configuration {
      ipv4_enabled    = false  # Private IP only
      private_network = google_compute_network.main.id
    }

    insights_config {
      query_insights_enabled  = true
      query_string_length     = 1024
      record_application_tags = true
      record_client_address   = false
    }

    database_flags {
      name  = "log_connections"
      value = "on"
    }

    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
  }

  deletion_protection = true

  depends_on = [google_project_service.apis]
}

# Read replica in secondary region
resource "google_sql_database_instance" "replica" {
  count = length(var.replica_regions)

  name                 = "${var.name_prefix}-pg-replica-${count.index}"
  project              = var.project_id
  region               = var.replica_regions[count.index]
  database_version     = "POSTGRES_15"
  master_instance_name = google_sql_database_instance.main.name

  replica_configuration {
    failover_target = false
  }

  settings {
    tier              = "db-custom-4-16384"
    availability_type = "ZONAL"

    disk_autoresize = true
    disk_type       = "PD_SSD"

    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.main.id
    }

    insights_config {
      query_insights_enabled = true
    }
  }

  deletion_protection = false

  depends_on = [google_sql_database_instance.main]
}

# ─── Memorystore for Redis ────────────────────────────────────────────────────

resource "google_redis_instance" "main" {
  name           = "${var.name_prefix}-redis"
  project        = var.project_id
  region         = var.primary_region
  tier           = "STANDARD_HA"  # HA tier with automatic failover
  memory_size_gb = 8
  redis_version  = "REDIS_7_0"

  authorized_network = google_compute_network.main.id

  redis_configs = {
    "maxmemory-policy" = "allkeys-lru"
  }

  labels = var.common_labels

  depends_on = [google_project_service.apis]
}

# ─── Cloud Monitoring: Replication Lag Alert ─────────────────────────────────

resource "google_monitoring_alert_policy" "db_replication_lag" {
  display_name = "${var.name_prefix}-db-replication-lag"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "Cloud SQL Replication Lag > ${var.max_replication_lag_s}s"

    condition_threshold {
      filter          = "resource.type=\"cloudsql_database\" AND metric.type=\"cloudsql.googleapis.com/database/replication/replica_lag\""
      duration        = "60s"
      comparison      = "COMPARISON_GT"
      threshold_value = var.max_replication_lag_s

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_MAX"
      }
    }
  }

  notification_channels = []  # Production: PagerDuty/OpsGenie channel IDs

  alert_strategy {
    auto_close = "604800s"  # 7 days
  }

  user_labels = var.common_labels

  depends_on = [google_project_service.apis]
}

# ─── Secret Manager (Keycloak + DB credentials) ───────────────────────────────

resource "google_secret_manager_secret" "db_password" {
  secret_id = "${var.name_prefix}-db-password"
  project   = var.project_id

  replication {
    auto {}
  }

  labels     = var.common_labels
  depends_on = [google_project_service.apis]
}

# ─── Outputs ──────────────────────────────────────────────────────────────────

output "api_endpoints" {
  description = "AgentIAM API endpoints on GCP"
  value = {
    primary_region   = var.primary_region
    gke_cluster_name = google_container_cluster.main.name
    # Production: GKE ingress IP
  }
}

output "db_connection_name" {
  description = "Cloud SQL instance connection name"
  value       = google_sql_database_instance.main.connection_name
  sensitive   = true
}

output "redis_host" {
  description = "Memorystore Redis host"
  value       = google_redis_instance.main.host
  sensitive   = true
}
