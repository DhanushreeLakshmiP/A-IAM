# AgentIAM Deployment Guide

*Sprint 24 Task 24.3 — Developer Documentation*

This guide covers deploying AgentIAM on Kubernetes (production) and Docker Compose (development).

---

## Prerequisites

### Production (Kubernetes)
- Kubernetes 1.29+
- Helm 3.14+
- `kubectl` configured with cluster admin access
- PostgreSQL 16+ (managed recommended: AWS RDS, GCP Cloud SQL, or Azure DB)
- Redis 7+ (managed recommended: AWS ElastiCache, Azure Cache)
- SPIRE 1.9+ compatible cluster
- Keycloak 24+
- AWS CloudHSM or HashiCorp Vault (for HSM-backed key storage)

### Development (Docker Compose)
- Docker Engine 24+
- Docker Compose 2.24+

---

## Production Deployment (Kubernetes + Helm)

### 1. Add the AgentIAM Helm Repository

```bash
helm repo add agentiam https://charts.agentiam.example.com
helm repo update
```

### 2. Create Namespace and Secrets

```bash
kubectl create namespace agentiam

# Database credentials (use External Secrets Operator in production)
kubectl create secret generic agentiam-db \
  --from-literal=url="postgresql://agentiam:PASSWORD@db.example.com:5432/agentiam" \
  --namespace agentiam

# Redis connection
kubectl create secret generic agentiam-redis \
  --from-literal=url="redis://redis.example.com:6379" \
  --namespace agentiam

# Keycloak admin credentials
kubectl create secret generic agentiam-keycloak \
  --from-literal=admin-password="KEYCLOAK_ADMIN_PASSWORD" \
  --namespace agentiam
```

### 3. Configure values.yaml

```yaml
# values.yaml
global:
  trustDomain: "agentiam.example.com"
  region: "us-east-1"

server:
  replicaCount: 3
  image:
    repository: ghcr.io/agentiam/server
    tag: "1.0.0"
  resources:
    requests:
      cpu: "500m"
      memory: "512Mi"
    limits:
      cpu: "2000m"
      memory: "2Gi"

gateway:
  replicaCount: 3
  image:
    repository: ghcr.io/agentiam/gateway
    tag: "1.0.0"

spire:
  enabled: true
  server:
    replicaCount: 1
    dataStorage:
      storageClass: "gp3"
      size: "10Gi"
  agent:
    attestor: k8s_sat          # Kubernetes Service Account Token
    socketPath: /run/spire/sockets/agent.sock

keycloak:
  enabled: true                # Set false to use external Keycloak
  realm: "agentiam"
  externalUrl: ""              # Required if enabled: false

database:
  existingSecret: "agentiam-db"
  maxConnections: 100

redis:
  existingSecret: "agentiam-redis"

ingress:
  enabled: true
  className: "nginx"
  annotations:
    cert-manager.io/cluster-issuer: "letsencrypt-prod"
  hosts:
    - host: agentiam.example.com
      paths:
        - path: /
          pathType: Prefix
  tls:
    - secretName: agentiam-tls
      hosts:
        - agentiam.example.com

monitoring:
  prometheus:
    enabled: true
    serviceMonitor: true
  grafana:
    enabled: true
```

### 4. Install AgentIAM

```bash
helm install agentiam agentiam/agentiam \
  --namespace agentiam \
  --values values.yaml \
  --wait \
  --timeout 10m
```

### 5. Verify Deployment

```bash
# Check all pods are running
kubectl get pods -n agentiam

# Expected output:
# agentiam-server-xxxxx           1/1  Running
# agentiam-gateway-xxxxx          1/1  Running
# agentiam-spire-server-xxxxx     1/1  Running
# agentiam-spire-agent-xxxxx      1/1  Running (DaemonSet)
# agentiam-keycloak-xxxxx         1/1  Running
# agentiam-admin-console-xxxxx    1/1  Running

# Check health endpoint
kubectl port-forward svc/agentiam-server 3000:3000 -n agentiam &
curl https://localhost:3000/health
# {"status":"ok","version":"1.0.0","aims":{"layers":9,"status":"OPERATIONAL"}}
```

### 6. Run Database Migrations

```bash
kubectl exec -n agentiam deploy/agentiam-server -- \
  npx prisma migrate deploy
```

### 7. Multi-Region Active-Active Setup

For 99.99% SLA, deploy to 3+ regions with shared PostgreSQL (AWS Aurora Global,
GCP AlloyDB, or Azure Cosmos DB for PostgreSQL with read replicas):

```bash
# Deploy to each region with the same Helm chart
for REGION in us-east-1 eu-west-1 ap-southeast-1; do
  helm install agentiam-$REGION agentiam/agentiam \
    --kube-context $REGION \
    --namespace agentiam \
    --values values-$REGION.yaml \
    --set global.region=$REGION \
    --set database.url="$(aws secretsmanager get-secret-value ...)"
done
```

---

## Development Deployment (Docker Compose)

```bash
git clone https://github.com/agentiam/agentiam.git
cd agentiam

# Start all services
docker compose -f infrastructure/docker/docker-compose.yml up -d

# Wait for services to be healthy (~60 seconds)
docker compose ps

# Run database migrations
docker compose exec server npx prisma migrate dev

# Verify health
curl http://localhost:3000/health
```

Services started by Docker Compose:
- `server` — AgentIAM API server (port 3000)
- `gateway` — Agent Identity Gateway (port 3001)
- `keycloak` — Keycloak authorization server (port 8080)
- `postgres` — PostgreSQL database (port 5432)
- `redis` — Redis cache (port 6379)
- `admin-console` — React admin UI (port 4000)

---

## Post-Deployment Configuration

### Create Initial Admin User

```bash
curl -X POST https://agentiam.example.com/v1/admin/setup \
  -H "Content-Type: application/json" \
  -d '{
    "adminEmail": "admin@example.com",
    "trustDomain": "agentiam.example.com",
    "organizationName": "ACME Corp"
  }'
```

### Configure SPIRE Trust Domain

```bash
kubectl exec -n agentiam deploy/agentiam-spire-server -- \
  spire-server bundle show -format spiffe > bundle.pem

# Register the bundle with the AgentIAM server
curl -X POST https://agentiam.example.com/v1/spire/trust-bundle \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  --data-binary @bundle.pem
```

---

## Upgrade

```bash
helm repo update
helm upgrade agentiam agentiam/agentiam \
  --namespace agentiam \
  --values values.yaml \
  --wait
```

Upgrades are zero-downtime: rolling updates with PodDisruptionBudgets ensure
at least 2/3 replicas remain available during the rollout.

---

## Uninstall

```bash
helm uninstall agentiam -n agentiam
kubectl delete namespace agentiam
```

> **Warning:** This deletes all agent registry data. Ensure backups are taken
> before uninstalling in production.

---

## Further Reading

- [Architecture Guide](architecture-guide.md)
- [Migration Guide](migration-guide.md)
- [Operator Runbooks](../runbooks/)
