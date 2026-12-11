#!/bin/bash
# Build and start the whole lab, then verify it. One command.
set -e
cd "$(dirname "$0")/.."
echo "== building images =="
docker compose build
echo "== starting stack =="
docker compose up -d
echo "== verifying (this waits for Loki/Grafana) =="
bash scripts/check_stage1.sh
