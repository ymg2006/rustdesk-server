#!/usr/bin/env bash
set -euo pipefail
cd /work
tar -xf /inputs/source.tar
export CARGO_HOME=/cache/cargo
export CARGO_TARGET_DIR=/cache/static-target
export CARGO_BUILD_JOBS=3
export DATABASE_URL=sqlite:/work/compile.sqlite3
export CC_x86_64_unknown_linux_musl=musl-gcc
unset CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER
unset SODIUM_USE_PKG_CONFIG LLVM_PROFILE_FILE RUSTFLAGS RUSTC_WRAPPER CARGO_ENCODED_RUSTFLAGS
python3 - <<'PY'
import sqlite3
with sqlite3.connect('/work/compile.sqlite3') as db:
    db.execute('CREATE TABLE IF NOT EXISTS peer (guid BLOB PRIMARY KEY NOT NULL, id VARCHAR(100) NOT NULL UNIQUE, uuid BLOB NOT NULL, pk BLOB NOT NULL, created_at DATETIME NOT NULL DEFAULT(current_timestamp), user BLOB, status TINYINT, note VARCHAR(300), info TEXT NOT NULL) WITHOUT ROWID')
PY
cargo build --locked --release --all-features --target x86_64-unknown-linux-musl > /results/static-build.log 2>&1
mkdir -p /results/static
cp /cache/static-target/x86_64-unknown-linux-musl/release/{hbbs,hbbr,rustdesk-utils} /results/static/
for executable in /results/static/*; do
    if readelf --program-headers "$executable" | grep -q INTERP; then
        printf 'Expected a static binary without a dynamic loader: %s\n' "$executable" >&2
        exit 1
    fi
    case "$executable" in
        */hbbs|*/hbbr) "$executable" --version ;;
    esac
done
RUSTDESK_TEST_BIN_DIR=/results/static RUSTDESK_TEST_ARTIFACTS=/results/static-e2e-artifacts \
    python3 tests/production_e2e.py > /results/static-e2e.log 2>&1 || {
        tail -n 50 /results/static-e2e.log
        exit 1
    }
