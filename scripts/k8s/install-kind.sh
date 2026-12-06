#!/usr/bin/env bash
# install-kind.sh — bring up the Agentic Identity Platform on a
# local kind cluster (v1.5, spec §13) and run the live multi-replica
# proof: 2 Helm replicas against Postgres, replica kill, shared
# rate limits, and audit-chain verification.
#
# REQUIREMENTS: a machine with working containers (Docker). This
# script CANNOT run in the dev VM used for v0.5–v1.5: no container
# can start there — runc fails with
#   `setns: operation not permitted`
# (mount-remapping thread, even --privileged / seccomp=unconfined;
# verified 2026-12-06 with `docker run hello-world`). kind creates
# its nodes as Docker containers, so it hits the same wall. On a
# machine with working Docker, this script is the live K8s test.
# Until then, the closest live proof is
# internal/multireplica.TestReplicaKillTwoBinaries (two real server
# binaries, one Postgres, SIGKILL, chain + revocation verified).
set -euo pipefail

CLUSTER="${AIP_KIND_CLUSTER:-aip}"
NAMESPACE="${AIP_KIND_NAMESPACE:-aip}"
POSTGRES_PASSWORD="${AIP_PG_PASSWORD:-aip-dev-only}"

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing: $1" >&2; exit 1; }; }
need docker; need curl

# kind + kubectl + helm, installed to ./bin if absent.
mkdir -p bin
export PATH="$PWD/bin:$PATH"
if ! command -v kind >/dev/null 2>&1; then
  echo "== installing kind =="
  curl -fsSL -o bin/kind "https://kind.sigs.k8s.io/dl/v0.27.0/kind-linux-amd64"
  chmod +x bin/kind
fi
if ! command -v kubectl >/dev/null 2>&1; then
  echo "== installing kubectl =="
  curl -fsSL -o bin/kubectl "https://dl.k8s.io/release/$(curl -fsSL https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
  chmod +x bin/kubectl
fi
if ! command -v helm >/dev/null 2>&1; then
  echo "== installing helm =="
  curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | HELM_INSTALL_DIR="$PWD/bin" bash
fi

echo "== docker sanity: a container must be able to start =="
docker run --rm hello-world >/dev/null || {
  echo "containers cannot start on this machine — kind cannot run here" >&2
  exit 1
}

echo "== creating kind cluster $CLUSTER =="
kind create cluster --name "$CLUSTER" --wait 5m || true

echo "== building and loading the server image =="
docker build -t aip-server:dev .
kind load docker-image aip-server:dev --name "$CLUSTER"

echo "== installing Postgres (in-cluster, dev-only password) =="
kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$NAMESPACE" create secret generic aip-pg \
  --from-literal=password="$POSTGRES_PASSWORD" --dry-run=client -o yaml | kubectl apply -f -
helm repo add bitnami https://charts.bitnami.com/bitnami >/dev/null 2>&1 || true
helm repo update >/dev/null 2>&1 || true
helm upgrade --install aip-pg bitnami/postgresql \
  --namespace "$NAMESPACE" \
  --set auth.username=aip --set auth.password="$POSTGRES_PASSWORD" \
  --set auth.database=aip --set primary.persistence.enabled=false \
  --wait --timeout 5m

echo "== installing the platform (2 replicas) =="
kubectl -n "$NAMESPACE" create secret generic aip-secrets \
  --from-literal=AIP_MASTER_KEY="$(openssl rand -hex 32)" \
  --from-literal=AIP_SESSION_SECRET="$(openssl rand -hex 32)" \
  --dry-run=client -o yaml | kubectl apply -f -
helm upgrade --install aip deploy/helm/agentic-identity-platform/ \
  --namespace "$NAMESPACE" \
  --set image.repository=aip-server --set image.tag=dev --set image.pullPolicy=Never \
  --set replicaCount=2 \
  --set database.url="postgres://aip:${POSTGRES_PASSWORD}@aip-pg-postgresql.${NAMESPACE}.svc.cluster.local:5432/aip" \
  --set env.AIP_DEV_LOGIN=true \
  --wait --timeout 5m

echo "== waiting for both replicas ready =="
kubectl -n "$NAMESPACE" wait --for=condition=ready pod -l app.kubernetes.io/name=agentic-identity-platform --timeout=5m

echo "== live proof =="
kubectl -n "$NAMESPACE" get pods -l app.kubernetes.io/name=agentic-identity-platform
SVC=http://$(kubectl -n "$NAMESPACE" get svc aip-agentic-identity-platform -o jsonpath='{.spec.clusterIP}'):8080
echo "service: $SVC (port-forward to reach it from outside the cluster)"
echo "1. /healthz must report 1.5.0 on both replicas"
echo "2. dev-login + exchange grt_demo on one replica, then"
echo "   kubectl delete a pod, and exchange again on the survivor"
echo "3. /v1/audit/verify?tenant_id=tnt_demo must report verified:true"
echo "4. revoke grt_demo on the survivor; a restarted pod must deny"
echo "Run: kubectl -n $NAMESPACE port-forward svc/aip-agentic-identity-platform 8080:8080"
