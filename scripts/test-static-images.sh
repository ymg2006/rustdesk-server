#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
engine="${CONTAINER_ENGINE:-}"
if [[ -z "$engine" ]]; then
    if command -v docker >/dev/null; then engine=docker; else engine=podman; fi
fi
[[ "$engine" == docker || "$engine" == podman ]]
if [[ "$engine" == podman ]]; then export XDG_RUNTIME_DIR="/run/user/$(id -u)"; fi
run_id="$(date -u +%Y%m%dT%H%M%SZ)-$$"
results="$(pwd)/target/container-images/$run_id"
mkdir -p "$results"
"$engine" build --tag localhost/rustdesk-test-toolchain:local --file tests/containers/Dockerfile tests/containers > "$results/toolchain-image.log" 2>&1
python3 tests/containers/snapshot.py "$results"
if ! "$engine" volume inspect rustdesk-test-cache >/dev/null 2>&1; then
    "$engine" volume create --label rustdesk.tests=true rustdesk-test-cache >/dev/null
fi
[[ "$("$engine" volume inspect --format '{{index .Labels "rustdesk.tests"}}' rustdesk-test-cache)" == true ]]
printf 'Building static release binaries; reports: %s\n' "$results"
"$engine" run --rm --name "rustdesk-static-build-$run_id" --label rustdesk.tests=true --cpus=3 --memory=5g \
    --volume rustdesk-test-cache:/cache --volume "$results:/inputs:ro" --volume "$results:/results:rw" \
    --volume "$(pwd)/tests/containers:/runner:ro" --entrypoint bash localhost/rustdesk-test-toolchain:local \
    -c 'cp /runner/build-static.sh /tmp/build-static.sh && exec bash /tmp/build-static.sh'
for kind in hbbs hbbr; do
    mkdir -p "$results/image-$kind"
    cp "$results/static/$kind" "$results/image-$kind/$kind"
    cp "docker/Dockerfile.$kind" "$results/image-$kind/Dockerfile"
    "$engine" build --label rustdesk.tests=true --tag "localhost/rustdesk-$kind-test:$run_id" "$results/image-$kind" > "$results/$kind-image.log" 2>&1
done
containers=()
network="rustdesk-test-net-$run_id"
data="rustdesk-test-data-$run_id"
network_created=false
data_created=false
cleanup() {
    for container in "${containers[@]}"; do
        "$engine" logs "$container" > "$results/$container.log" 2>&1 || true
        "$engine" rm -f "$container" >/dev/null 2>&1 || true
    done
    if $network_created; then "$engine" network rm "$network" >/dev/null; fi
    if $data_created; then "$engine" volume rm "$data" >/dev/null; fi
}
trap cleanup EXIT
network_options=()
if [[ "$engine" == podman ]]; then network_options+=(--disable-dns); fi
"$engine" network create --internal "${network_options[@]}" --label rustdesk.tests=true "$network" >/dev/null
network_created=true
if "$engine" volume inspect "$data" >/dev/null 2>&1; then
    printf 'Refusing to overwrite an existing data volume\n' >&2
    exit 2
fi
"$engine" volume create --label rustdesk.tests=true "$data" >/dev/null
data_created=true
for kind in hbbs hbbr; do
    name="rustdesk-image-$kind-$run_id"
    if "$engine" container inspect "$name" >/dev/null 2>&1; then
        printf 'Refusing to overwrite an existing container\n' >&2
        exit 2
    fi
    containers+=("$name")
    options=()
    if [[ "$kind" == hbbs ]]; then options=(--volume "$data:/data" --workdir /data --env DB_URL=/data/peers.sqlite3 --env TEST_HBBS=no); fi
    "$engine" run -d --name "$name" --label rustdesk.tests=true --network "$network" --network-alias "$kind" --read-only \
        "${options[@]}" "localhost/rustdesk-$kind-test:$run_id" --key container-test-license >/dev/null
    "$engine" cp "$name:/etc/ssl/certs/ca-certificates.crt" "$results/$kind-ca-certificates.crt"
done
hbbs_ip="$("$engine" inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "rustdesk-image-hbbs-$run_id")"
hbbr_ip="$("$engine" inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "rustdesk-image-hbbr-$run_id")"
"$engine" run --rm --network "$network" --env RUSTDESK_TEST_BIN_DIR=/unused \
    --env "RUSTDESK_HBBS_HOST=$hbbs_ip" --env "RUSTDESK_HBBR_HOST=$hbbr_ip" \
    --volume "$(pwd)/tests:/tests:ro" --entrypoint python3 localhost/rustdesk-test-toolchain:local \
    /tests/containers/image_probe.py > "$results/image-probe.json"
for kind in hbbs hbbr; do "$engine" logs "rustdesk-image-$kind-$run_id" > "$results/$kind.log" 2>&1; done
cat "$results/image-probe.json"
