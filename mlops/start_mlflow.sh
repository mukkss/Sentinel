#!/bin/bash

cd "$(dirname "$0")" || exit 1

echo "Starting MLflow server..."
docker compose up -d