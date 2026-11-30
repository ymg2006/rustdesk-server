#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
engine="${CONTAINER_ENGINE:-}"
if [[ -z "$engine" ]]; then
    if command -v docker >/dev/null; then engine=docker; else engine=podman; fi
fi
if [[ "$engine" != docker && "$engine" != podman ]]; then
    printf 'CONTAINER_ENGINE must be docker or podman\n' >&2
    exit 2
fi
command -v "$engine" >/dev/null
if [[ "$engine" == podman ]]; then
    export XDG_RUNTIME_DIR="/run/user/$(id -u)"
fi
run_id="$(date -u +%Y%m%dT%H%M%SZ)-$$"
results="$(pwd)/target/container-tests/$run_id"
mkdir -p "$results"
"$engine" build --tag localhost/rustdesk-test-toolchain:local --file tests/containers/Dockerfile tests/containers > "$results/image-build.log" 2>&1
python3 tests/containers/snapshot.py "$results"
if "$engine" volume inspect rustdesk-test-cache >/dev/null 2>&1; then
    owner="$("$engine" volume inspect --format '{{index .Labels "rustdesk.tests"}}' rustdesk-test-cache)"
    if [[ "$owner" != true ]]; then
        printf 'Refusing to reuse a cache volume not owned by these tests\n' >&2
        exit 2
    fi
else
    "$engine" volume create --label rustdesk.tests=true rustdesk-test-cache >/dev/null
fi
printf 'Running %s; reports: %s\n' "$engine" "$results"
"$engine" run --rm --name "rustdesk-tests-$run_id" --label rustdesk.tests=true \
    --cpus=4 --memory=6g \
    --env "MINIMUM_LINE_COVERAGE=${MINIMUM_LINE_COVERAGE:-80}" \
    --volume rustdesk-test-cache:/cache \
    --volume "$results:/inputs:ro" --volume "$results:/results:rw" \
    --volume "$(pwd)/tests/containers:/runner:ro" \
    localhost/rustdesk-test-toolchain:local
