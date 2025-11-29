#!/bin/bash
set -e

# ==============================================================================
# 1. 프로젝트 루트 경로 찾기 (핵심!)
#    이 스크립트가 있는 곳(cmd/crypto)에서 두 단계 위(../..)가 루트임
# ==============================================================================
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
PROJECT_ROOT="$SCRIPT_DIR/../.."

# 현재 위치를 프로젝트 루트로 이동 (그래야 go.mod, internal 등을 참조 가능)
cd "$PROJECT_ROOT"

echo "📂 Project Root detected: $(pwd)"

# ==============================================================================
# 2. 컨테이너 런타임 감지 (Podman/Docker)
# ==============================================================================
if command -v podman &> /dev/null; then
    CONTAINER_CMD="podman"
elif command -v docker &> /dev/null; then
    CONTAINER_CMD="docker"
else
    echo "❌ Docker or Podman not found."
    exit 1
fi

# ==============================================================================
# 3. 변수 설정 (모듈별로 이름만 바꿔주면 됨)
# ==============================================================================
GITHUB_USER="dutch-log"
IMAGE_NAME="crypto"
REGISTRY="ghcr.io"
FULL_IMAGE_NAME="$REGISTRY/$GITHUB_USER/$IMAGE_NAME"

# Git 해시 등 태그 설정
if command -v git &> /dev/null && git rev-parse --is-inside-work-tree &> /dev/null; then
    GIT_HASH=$(git rev-parse --short HEAD 2>/dev/null || echo "no-commit")
else
    GIT_HASH="nogit"
fi
TIMESTAMP=$(date +%Y%m%d-%H%M%S)
TAG="$TIMESTAMP-$GIT_HASH"

# ==============================================================================
# 4. 빌드 및 푸시
#    [중요] -f 옵션으로 Dockerfile의 위치를 명시해줍니다.
#    마지막 점(.)은 프로젝트 루트(현재 위치)를 의미합니다.
# ==============================================================================
echo "📦 Building $IMAGE_NAME from root context..."

$CONTAINER_CMD build \
  --platform linux/amd64 \
  -f cmd/crypto/Dockerfile \
  -t "$FULL_IMAGE_NAME:$TAG" \
  -t "$FULL_IMAGE_NAME:latest" \
  .  # <--- 빌드 컨텍스트는 무조건 루트여야 함!

echo "⬆️  Pushing to GHCR..."
$CONTAINER_CMD push "$FULL_IMAGE_NAME:$TAG"
$CONTAINER_CMD push "$FULL_IMAGE_NAME:latest"

echo "✅ Done!"