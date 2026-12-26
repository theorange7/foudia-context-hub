#!/usr/bin/env bash
# One CI script for agents and people: format, vet, test and build.
# Lint and the secret scan join it in a later step.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== format"
unformatted="$(gofmt -l .)"
if [ -n "$unformatted" ]; then
  echo "these files need gofmt:"
  echo "$unformatted"
  exit 1
fi

echo "== vet"
go vet ./...

echo "== test"
go test -race ./...

echo "== build"
CGO_ENABLED=0 go build -o /dev/null ./cmd/...

echo "ok"
