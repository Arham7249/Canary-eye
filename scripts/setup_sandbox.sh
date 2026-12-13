#!/usr/bin/env bash
set -euo pipefail

IMAGE_NAME="${CANARYEYE_SANDBOX_IMAGE:-canaryeye-sandbox:latest}"
echo "Building CanaryEye sandbox image (${IMAGE_NAME}) with Python 3.12, Node.js 20 (npm/npx), and uv/uvx..."
docker build -t "${IMAGE_NAME}" .
echo "Verifying runtimes inside ${IMAGE_NAME}..."
docker run --rm "${IMAGE_NAME}" sh -c "python --version && node --version && npm --version && npx --version && uv --version && uvx --version"
echo "Done. Set SANDBOX_MODE=docker and CANARYEYE_DOCKER_IMAGE=${IMAGE_NAME} to run targets in isolated containers."
