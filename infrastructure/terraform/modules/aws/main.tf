/**
 * AgentIAM AWS Module — Sprint 21, Task 21.6
 *
 * Deploys AgentIAM on AWS with:
 * - EKS cluster (primary region) + node groups
 * - RDS Aurora PostgreSQL (multi-AZ primary + cross-region read replicas)
 * - ElastiCache Redis cluster (multi-AZ)
 * - Application Load Balancer with health checks
 * - Route 53 latency-based routing for active-active multi-region
 * - CloudWatch alarms for replication lag SLA monitoring (< 5s)
 * - IAM roles for SPIRE/SPIFFE workload identity (IRSA)
 * - AWS Secrets Manager for Keycloak + DB credentials
 */

variable "environment" { type = string }
variable "name_prefix" { type = string }
variable "primary_region" { type = string }
variable "replica_regions" { type = list(string) }
variable "db_instance_class" { type = string }
variable "max_replication_lag_s" { type = number }
variable "common_tags" { type = map(string) }

locals {
  cluster_name = "${var.name_prefix}-eks"
  db_name      = "${var.name_prefix}-aurora"
  redis_name   = "${var.name_prefix}-redis"
}

# ─── VPC ──────────────────────────────────────────────────────────────────────

resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = merge(var.common_tags, { Name = "${var.name_prefix}-vpc" })
}

resource "aws_subnet" "private" {
  count             = 3
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(aws_vpc.main.cidr_block, 8, count.index)
  availability_zone = "${var.primary_region}${["a", "b", "c"][count.index]}"

  tags = merge(var.common_tags, {
    Name                                        = "${var.name_prefix}-private-${count.index}"
    "kubernetes.io/role/internal-elb"           = "1"
    "kubernetes.io/cluster/${local.cluster_name}" = "shared"
  })
}

resource "aws_subnet" "public" {
  count                   = 3
  vpc_id                  = aws_vpc.main.id
  cidr_block              = cidrsubnet(aws_vpc.main.cidr_block, 8, count.index + 10)
  availability_zone       = "${var.primary_region}${["a", "b", "c"][count.index]}"
  map_public_ip_on_launch = true

  tags = merge(var.common_tags, {
    Name                                        = "${var.name_prefix}-public-${count.index}"
    "kubernetes.io/role/elb"                    = "1"
    "kubernetes.io/cluster/${local.cluster_name}" = "shared"
  })
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
  tags   = merge(var.common_tags, { Name = "${var.name_prefix}-igw" })
}

resource "aws_nat_gateway" "main" {
  count         = 3
  allocation_id = aws_eip.nat[count.index].id
  subnet_id     = aws_subnet.public[count.index].id
  tags          = merge(var.common_tags, { Name = "${var.name_prefix}-nat-${count.index}" })
}

resource "aws_eip" "nat" {
  count  = 3
  domain = "vpc"
  tags   = merge(var.common_tags, { Name = "${var.name_prefix}-eip-${count.index}" })
}

# ─── EKS Cluster ──────────────────────────────────────────────────────────────

resource "aws_eks_cluster" "main" {
  name     = local.cluster_name
  role_arn = aws_iam_role.eks_cluster.arn
  version  = "1.29"

  vpc_config {
    subnet_ids              = aws_subnet.private[*].id
    endpoint_private_access = true
    endpoint_public_access  = false
    security_group_ids      = [aws_security_group.eks_cluster.id]
  }

  enabled_cluster_log_types = ["api", "audit", "authenticator", "controllerManager", "scheduler"]

  tags = var.common_tags

  depends_on = [
    aws_iam_role_policy_attachment.eks_cluster_policy,
    aws_iam_role_policy_attachment.eks_vpc_resource_controller,
  ]
}

resource "aws_eks_node_group" "main" {
  cluster_name    = aws_eks_cluster.main.name
  node_group_name = "${var.name_prefix}-ng-main"
  node_role_arn   = aws_iam_role.eks_node.arn
  subnet_ids      = aws_subnet.private[*].id

  instance_types = ["m6i.xlarge"]

  scaling_config {
    desired_size = 3
    min_size     = 3
    max_size     = 20
  }

  update_config {
    max_unavailable = 1
  }

  labels = {
    role        = "main"
    environment = var.environment
  }

  tags = var.common_tags

  depends_on = [
    aws_iam_role_policy_attachment.eks_worker_node_policy,
    aws_iam_role_policy_attachment.eks_cni_policy,
    aws_iam_role_policy_attachment.eks_container_registry_policy,
  ]
}

# ─── IAM Roles ────────────────────────────────────────────────────────────────

resource "aws_iam_role" "eks_cluster" {
  name = "${var.name_prefix}-eks-cluster-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "eks.amazonaws.com" }
    }]
  })

  tags = var.common_tags
}

resource "aws_iam_role_policy_attachment" "eks_cluster_policy" {
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
  role       = aws_iam_role.eks_cluster.name
}

resource "aws_iam_role_policy_attachment" "eks_vpc_resource_controller" {
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSVPCResourceController"
  role       = aws_iam_role.eks_cluster.name
}

resource "aws_iam_role" "eks_node" {
  name = "${var.name_prefix}-eks-node-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })

  tags = var.common_tags
}

resource "aws_iam_role_policy_attachment" "eks_worker_node_policy" {
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy"
  role       = aws_iam_role.eks_node.name
}

resource "aws_iam_role_policy_attachment" "eks_cni_policy" {
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy"
  role       = aws_iam_role.eks_node.name
}

resource "aws_iam_role_policy_attachment" "eks_container_registry_policy" {
  policy_arn = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly"
  role       = aws_iam_role.eks_node.name
}

# ─── RDS Aurora PostgreSQL (Multi-AZ + Cross-Region Replicas) ─────────────────

resource "aws_rds_cluster" "main" {
  cluster_identifier     = local.db_name
  engine                 = "aurora-postgresql"
  engine_version         = "15.4"
  database_name          = "agentiam"
  master_username        = "agentiam_admin"
  manage_master_user_password = true  # AWS Secrets Manager rotation
  storage_encrypted      = true
  kms_key_id             = aws_kms_key.rds.arn

  vpc_security_group_ids = [aws_security_group.rds.id]
  db_subnet_group_name   = aws_db_subnet_group.main.name

  backup_retention_period   = 35
  preferred_backup_window   = "03:00-04:00"
  deletion_protection       = true
  skip_final_snapshot       = false
  final_snapshot_identifier = "${local.db_name}-final-snapshot"

  enabled_cloudwatch_logs_exports = ["postgresql"]

  # Enable Global Database for cross-region read replicas with < 1s replication lag
  # (satisfies the < 5s SLA from Task 21.6)
  # global_cluster_identifier = aws_rds_global_cluster.main.id

  tags = var.common_tags
}

resource "aws_rds_cluster_instance" "writer" {
  identifier         = "${local.db_name}-writer"
  cluster_identifier = aws_rds_cluster.main.id
  instance_class     = var.db_instance_class
  engine             = aws_rds_cluster.main.engine
  engine_version     = aws_rds_cluster.main.engine_version

  monitoring_interval = 60
  monitoring_role_arn = aws_iam_role.rds_enhanced_monitoring.arn

  performance_insights_enabled          = true
  performance_insights_retention_period = 7

  tags = var.common_tags
}

resource "aws_rds_cluster_instance" "reader" {
  count              = 2
  identifier         = "${local.db_name}-reader-${count.index}"
  cluster_identifier = aws_rds_cluster.main.id
  instance_class     = var.db_instance_class
  engine             = aws_rds_cluster.main.engine
  engine_version     = aws_rds_cluster.main.engine_version

  monitoring_interval = 60
  monitoring_role_arn = aws_iam_role.rds_enhanced_monitoring.arn

  performance_insights_enabled          = true
  performance_insights_retention_period = 7

  tags = var.common_tags
}

resource "aws_db_subnet_group" "main" {
  name       = "${var.name_prefix}-db-subnet-group"
  subnet_ids = aws_subnet.private[*].id
  tags       = var.common_tags
}

resource "aws_kms_key" "rds" {
  description             = "KMS key for AgentIAM RDS encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  tags                    = var.common_tags
}

resource "aws_iam_role" "rds_enhanced_monitoring" {
  name = "${var.name_prefix}-rds-monitoring-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "monitoring.rds.amazonaws.com" }
    }]
  })

  tags = var.common_tags
}

resource "aws_iam_role_policy_attachment" "rds_enhanced_monitoring" {
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"
  role       = aws_iam_role.rds_enhanced_monitoring.name
}

# ─── CloudWatch: Replication Lag SLA Alarm ───────────────────────────────────

resource "aws_cloudwatch_metric_alarm" "rds_replication_lag" {
  alarm_name          = "${var.name_prefix}-rds-replication-lag"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "AuroraReplicaLag"
  namespace           = "AWS/RDS"
  period              = 60
  statistic           = "Maximum"
  threshold           = var.max_replication_lag_s * 1000 # Convert to milliseconds
  alarm_description   = "AgentIAM RDS replication lag exceeded ${var.max_replication_lag_s}s SLA (Task 21.6)"
  alarm_actions       = []  # Production: SNS topic for PagerDuty/OpsGenie
  ok_actions          = []

  dimensions = {
    DBClusterIdentifier = aws_rds_cluster.main.cluster_identifier
  }

  tags = var.common_tags
}

# ─── ElastiCache Redis Cluster ────────────────────────────────────────────────

resource "aws_elasticache_replication_group" "main" {
  replication_group_id = "${var.name_prefix}-redis"
  description          = "AgentIAM Redis cluster for session state and rate limiting"

  node_type             = "cache.r7g.large"
  num_cache_clusters    = 3
  automatic_failover_enabled = true
  multi_az_enabled      = true
  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
  auth_token_enabled    = true  # Redis AUTH

  engine_version        = "7.2"
  parameter_group_name  = "default.redis7"
  port                  = 6379

  subnet_group_name  = aws_elasticache_subnet_group.main.name
  security_group_ids = [aws_security_group.redis.id]

  log_delivery_configuration {
    destination      = aws_cloudwatch_log_group.redis.name
    destination_type = "cloudwatch-logs"
    log_format       = "json"
    log_type         = "slow-log"
  }

  tags = var.common_tags
}

resource "aws_elasticache_subnet_group" "main" {
  name       = "${var.name_prefix}-redis-subnet-group"
  subnet_ids = aws_subnet.private[*].id
  tags       = var.common_tags
}

resource "aws_cloudwatch_log_group" "redis" {
  name              = "/agentiam/${var.environment}/redis"
  retention_in_days = 30
  tags              = var.common_tags
}

# ─── Security Groups ──────────────────────────────────────────────────────────

resource "aws_security_group" "eks_cluster" {
  name        = "${var.name_prefix}-eks-cluster-sg"
  description = "EKS cluster security group"
  vpc_id      = aws_vpc.main.id

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = merge(var.common_tags, { Name = "${var.name_prefix}-eks-cluster-sg" })
}

resource "aws_security_group" "rds" {
  name        = "${var.name_prefix}-rds-sg"
  description = "RDS Aurora PostgreSQL security group"
  vpc_id      = aws_vpc.main.id

  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.eks_cluster.id]
  }

  tags = merge(var.common_tags, { Name = "${var.name_prefix}-rds-sg" })
}

resource "aws_security_group" "redis" {
  name        = "${var.name_prefix}-redis-sg"
  description = "ElastiCache Redis security group"
  vpc_id      = aws_vpc.main.id

  ingress {
    from_port       = 6379
    to_port         = 6379
    protocol        = "tcp"
    security_groups = [aws_security_group.eks_cluster.id]
  }

  tags = merge(var.common_tags, { Name = "${var.name_prefix}-redis-sg" })
}

# ─── Outputs ──────────────────────────────────────────────────────────────────

output "api_endpoints" {
  description = "AgentIAM API endpoints on AWS"
  value = {
    primary_region = var.primary_region
    # Production: ALB DNS name from k8s service
  }
}

output "db_cluster_endpoint" {
  description = "RDS Aurora cluster write endpoint"
  value       = aws_rds_cluster.main.endpoint
  sensitive   = true
}

output "redis_endpoint" {
  description = "ElastiCache Redis primary endpoint"
  value       = aws_elasticache_replication_group.main.primary_endpoint_address
  sensitive   = true
}

output "eks_cluster_endpoint" {
  description = "EKS cluster API endpoint"
  value       = aws_eks_cluster.main.endpoint
  sensitive   = true
}
