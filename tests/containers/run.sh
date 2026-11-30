#!/usr/bin/env bash
set -euo pipefail
export CARGO_HOME=/cache/cargo
export CARGO_TARGET_DIR=/cache/target
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export DATABASE_URL=sqlite:/work/compile.sqlite3
export XDG_CONFIG_HOME=/work/config
export SODIUM_USE_PKG_CONFIG=1
cd /work
tar -xf /inputs/source.tar
python3 - <<'PY'
import sqlite3
with sqlite3.connect('/work/compile.sqlite3') as db:
    db.execute('CREATE TABLE IF NOT EXISTS peer (guid BLOB PRIMARY KEY NOT NULL, id VARCHAR(100) NOT NULL UNIQUE, uuid BLOB NOT NULL, pk BLOB NOT NULL, created_at DATETIME NOT NULL DEFAULT(current_timestamp), user BLOB, status TINYINT, note VARCHAR(300), info TEXT NOT NULL) WITHOUT ROWID')
PY
rustc --version | tee /results/toolchain.txt
cargo llvm-cov --version | tee -a /results/toolchain.txt
cargo llvm-cov show-env --sh > /results/coverage-env.sh
source /results/coverage-env.sh
# Old workspace binaries retain coverage maps for deleted or moved source lines.
# Rebuild these packages while keeping downloaded and compiled dependency caches.
python3 - <<'PY'
from pathlib import Path
cache = Path('/cache/target')
if cache.resolve() != cache or cache.is_symlink():
    raise SystemExit('Refusing to clean a redirected test cache')
cache.mkdir(exist_ok=True)
tag = cache / 'CACHEDIR.TAG'
if not tag.exists():
    tag.write_text('Signature: 8a477f597d28d172789f06886806bc55\n')
PY
cargo clean --package hbbs --package hbb_common --target-dir "$CARGO_LLVM_COV_TARGET_DIR" > /results/coverage-clean.log 2>&1
python3 - <<'PY'
from pathlib import Path
for profile in Path('/cache/target').glob('*.profraw'):
    profile.unlink()
PY
set +e
cargo test --locked --workspace --all-features --no-fail-fast > /results/unit.log 2>&1
unit_status=$?
set -e
printf '%s\n' "$unit_status" > /results/unit-exit-code.txt
cargo build --locked --bins --target-dir "$CARGO_LLVM_COV_TARGET_DIR" > /results/build.log 2>&1
set +e
RUSTDESK_TEST_BIN_DIR="$CARGO_LLVM_COV_TARGET_DIR/debug" RUSTDESK_TEST_ARTIFACTS=/results/e2e-artifacts python3 tests/production_e2e.py > /results/e2e.log 2>&1
e2e_status=$?
set -e
printf '%s\n' "$e2e_status" > /results/e2e-exit-code.txt
cargo llvm-cov report --json --output-path /results/coverage.json
cargo llvm-cov report --lcov --output-path /results/lcov.info
cargo llvm-cov report --html --output-dir /results/coverage
cargo llvm-cov report --summary-only > /results/coverage-summary.txt
cat /results/coverage-summary.txt
python3 tests/containers/coverage_summary.py /results/lcov.info --minimum-lines "${MINIMUM_LINE_COVERAGE:-0}" | tee /results/production-coverage-summary.txt
if (( unit_status != 0 || e2e_status != 0 )); then
    tail -n 40 /results/unit.log /results/e2e.log
    exit 1
fi
