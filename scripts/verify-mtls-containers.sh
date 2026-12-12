#!/usr/bin/env bash
# 两个容器跑真实 mTLS：agent 侧 serve，控制端侧 connect（#38 验收演示）。
#
# 用法：scripts/verify-mtls-containers.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PKI_DIR="$ROOT/.verify/pki"
COMPOSE="$ROOT/docker/docker-compose.agent.yml"

echo "== 构建 agent 镜像 =="
docker build -f "$ROOT/docker/Dockerfile.agent" -t system-monitor-agent:verify "$ROOT"

echo "== 生成本地 PKI（CA + agent + control + CRL）=="
rm -rf "$PKI_DIR"
mkdir -p "$PKI_DIR"
docker run --rm --entrypoint gen-pki -v "$PKI_DIR:/pki" system-monitor-agent:verify --dir /pki

echo "== 起两个容器：agent serve + control connect =="
docker compose -f "$COMPOSE" up --abort-on-container-exit --exit-code-from control

echo "== mTLS 容器演示通过 =="
