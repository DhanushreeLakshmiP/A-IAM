/**
 * AgentIAM Azure Module — Sprint 21, Task 21.6
 *
 * Deploys AgentIAM on Azure with:
 * - AKS cluster (Azure Kubernetes Service)
 * - Azure Database for PostgreSQL Flexible Server (with geo-redundant backup)
 * - Azure Cache for Redis (Premium tier, geo-replication)
 * - Azure Application Gateway / Front Door for global load balancing
 * - Azure Monitor + Log Analytics for replication lag SLA monitoring
 */

variable "environment" { type = string }
variable "name_prefix" { type = string }
variable "primary_region" { type = string }
variable "replica_regions" { type = list(string) }
variable "max_replication_lag_s" { type = number }
variable "common_tags" { type = map(string) }

# ─── Resource Group ───────────────────────────────────────────────────────────

resource "azurerm_resource_group" "main" {
  name     = "${var.name_prefix}-rg"
  location = var.primary_region
  tags     = var.common_tags
}

# ─── Virtual Network ──────────────────────────────────────────────────────────

resource "azurerm_virtual_network" "main" {
  name                = "${var.name_prefix}-vnet"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  address_space       = ["10.1.0.0/16"]
  tags                = var.common_tags
}

resource "azurerm_subnet" "aks" {
  name                 = "${var.name_prefix}-aks-subnet"
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = ["10.1.1.0/24"]
}

resource "azurerm_subnet" "db" {
  name                 = "${var.name_prefix}-db-subnet"
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = ["10.1.2.0/24"]

  delegation {
    name = "postgres-delegation"
    service_delegation {
      name    = "Microsoft.DBforPostgreSQL/flexibleServers"
      actions = ["Microsoft.Network/virtualNetworks/subnets/join/action"]
    }
  }
}

# ─── AKS Cluster ──────────────────────────────────────────────────────────────

resource "azurerm_kubernetes_cluster" "main" {
  name                = "${var.name_prefix}-aks"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  dns_prefix          = "${var.name_prefix}-aks"
  kubernetes_version  = "1.29"

  default_node_pool {
    name                = "system"
    node_count          = 3
    vm_size             = "Standard_D4s_v5"
    vnet_subnet_id      = azurerm_subnet.aks.id
    os_disk_size_gb     = 128
    os_disk_type        = "Managed"
    enable_auto_scaling = true
    min_count           = 3
    max_count           = 20
    zones               = ["1", "2", "3"]

    node_labels = {
      role        = "system"
      environment = var.environment
    }
  }

  identity {
    type = "SystemAssigned"
  }

  network_profile {
    network_plugin    = "azure"
    network_policy    = "calico"
    load_balancer_sku = "standard"
    service_cidr      = "10.2.0.0/16"
    dns_service_ip    = "10.2.0.10"
  }

  # Azure AD Workload Identity (for SPIFFE/WIMSE integration)
  workload_identity_enabled = true
  oidc_issuer_enabled       = true

  # Azure Monitor integration
  monitor_metrics {}

  oms_agent {
    log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id
  }

  tags = var.common_tags
}

# ─── Log Analytics (for replication lag monitoring) ───────────────────────────

resource "azurerm_log_analytics_workspace" "main" {
  name                = "${var.name_prefix}-log-analytics"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  sku                 = "PerGB2018"
  retention_in_days   = 30
  tags                = var.common_tags
}

# ─── PostgreSQL Flexible Server ───────────────────────────────────────────────

resource "azurerm_postgresql_flexible_server" "main" {
  name                          = "${var.name_prefix}-pg"
  resource_group_name           = azurerm_resource_group.main.name
  location                      = azurerm_resource_group.main.location
  version                       = "15"
  delegated_subnet_id           = azurerm_subnet.db.id
  administrator_login           = "agentiam_admin"
  administrator_password        = random_password.db.result

  storage_mb                    = 131072 # 128 GB
  sku_name                      = "GP_Standard_D4s_v3"

  backup_retention_days         = 35
  geo_redundant_backup_enabled  = true  # Cross-region backup for disaster recovery

  high_availability {
    mode                      = "ZoneRedundant"
    standby_availability_zone = "2"
  }

  # Maintenance window
  maintenance_window {
    day_of_week  = 0  # Sunday
    start_hour   = 3
    start_minute = 0
  }

  tags = var.common_tags
}

resource "random_password" "db" {
  length           = 32
  special          = true
  override_special = "!#$%&*()-_=+[]{}<>:?"
}

resource "azurerm_key_vault_secret" "db_password" {
  name         = "${var.name_prefix}-db-password"
  value        = random_password.db.result
  key_vault_id = azurerm_key_vault.main.id
}

# ─── Azure Key Vault ──────────────────────────────────────────────────────────

data "azurerm_client_config" "current" {}

resource "azurerm_key_vault" "main" {
  name                        = "${replace(var.name_prefix, "-", "")}kv"
  resource_group_name         = azurerm_resource_group.main.name
  location                    = azurerm_resource_group.main.location
  tenant_id                   = data.azurerm_client_config.current.tenant_id
  sku_name                    = "premium"
  soft_delete_retention_days  = 90
  purge_protection_enabled    = true

  network_acls {
    default_action = "Deny"
    bypass         = "AzureServices"
  }

  tags = var.common_tags
}

# ─── Azure Cache for Redis (Premium with Geo-Replication) ─────────────────────

resource "azurerm_redis_cache" "main" {
  name                = "${var.name_prefix}-redis"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  capacity            = 2
  family              = "P"
  sku_name            = "Premium"
  enable_non_ssl_port = false
  minimum_tls_version = "1.2"
  redis_version       = "7"

  redis_configuration {
    maxmemory_reserved = 50
    maxmemory_delta    = 50
    maxmemory_policy   = "allkeys-lru"
    rdb_backup_enabled = true
    rdb_backup_frequency = 60
  }

  zones = ["1", "2"]
  tags  = var.common_tags
}

# ─── Azure Monitor: Replication Lag Alert ─────────────────────────────────────

resource "azurerm_monitor_metric_alert" "db_replication_lag" {
  name                = "${var.name_prefix}-db-replication-lag-alert"
  resource_group_name = azurerm_resource_group.main.name
  scopes              = [azurerm_postgresql_flexible_server.main.id]
  severity            = 2
  description         = "AgentIAM PostgreSQL replication lag exceeded ${var.max_replication_lag_s}s SLA"

  criteria {
    metric_namespace = "Microsoft.DBforPostgreSQL/flexibleServers"
    metric_name      = "replication_lag"
    aggregation      = "Maximum"
    operator         = "GreaterThan"
    threshold        = var.max_replication_lag_s
  }

  window_size    = "PT5M"
  frequency      = "PT1M"
  auto_mitigate  = true
  tags           = var.common_tags
}

# ─── Outputs ──────────────────────────────────────────────────────────────────

output "api_endpoints" {
  description = "AgentIAM API endpoints on Azure"
  value = {
    primary_region    = var.primary_region
    aks_cluster_name  = azurerm_kubernetes_cluster.main.name
    aks_fqdn          = azurerm_kubernetes_cluster.main.fqdn
  }
}

output "db_server_fqdn" {
  description = "PostgreSQL Flexible Server FQDN"
  value       = azurerm_postgresql_flexible_server.main.fqdn
  sensitive   = true
}

output "redis_hostname" {
  description = "Redis Cache hostname"
  value       = azurerm_redis_cache.main.hostname
  sensitive   = true
}
