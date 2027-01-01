#!/usr/bin/env bash
# One CI script for agents and people: format, vet, lint, secret scan, test
# and build. The stages after the format check do not depend on each other,
# so they run side by side.
set -euo pipefail
cd "$(dirname "$0")/.."

# Pinned here and run with go run, so go.mod stays free of them.
staticcheck=honnef.co/go/tools/cmd/staticcheck@v0.8.2
gitleaks=github.com/zricethezav/gitleaks/v8@v8.30.1

echo "== format"
unformatted="$(gofmt -l .)"
if [ -n "$unformatted" ]; then
  echo "these files need gofmt:"
  echo "$unformatted"
  exit 1
fi

secrets() {
  # Every commit, then what is not committed yet. --redact keeps a finding's
  # value out of the output.
  go run "$gitleaks" git --redact --no-banner --log-level warn . &&
    go run "$gitleaks" git --pre-commit --redact --no-banner --log-level warn . &&
    go run "$gitleaks" git --staged --redact --no-banner --log-level warn .
}
build() { CGO_ENABLED=0 go build -o /dev/null ./cmd/...; }

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
stages=(vet lint secrets test build)
pids=()
go vet ./... >"$out/vet" 2>&1 & pids+=($!)
go run "$staticcheck" ./... >"$out/lint" 2>&1 & pids+=($!)
secrets >"$out/secrets" 2>&1 & pids+=($!)
go test -race ./... >"$out/test" 2>&1 & pids+=($!)
build >"$out/build" 2>&1 & pids+=($!)

failed=0
for i in "${!stages[@]}"; do
  code=0
  wait "${pids[$i]}" || code=$?
  echo "== ${stages[$i]}"
  cat "$out/${stages[$i]}"
  if [ "$code" -ne 0 ]; then
    echo "${stages[$i]} failed"
    failed=1
  fi
done
[ "$failed" -eq 0 ] || exit 1
echo "ok"
