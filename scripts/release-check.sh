#!/usr/bin/env bash
# ==============================================================================
# Ether Release Preflight Check
# ==============================================================================
# Verifies codebase health, AST invariants, test suite, benchmark thresholds,
# wheel build, and bundled asset integrity before release.
set -euo pipefail

echo "========================================================"
echo "          Ether Release Preflight Sanity Check          "
echo "========================================================"

PYTHON_BIN="python3"
if [ -f ".venv/bin/python" ]; then
    PYTHON_BIN=".venv/bin/python"
fi

work_dir="$(mktemp -d)"
trap 'rm -rf -- "$work_dir"' EXIT
export UV_CACHE_DIR="${UV_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/uv}"
export HOME="$work_dir/home"
export ETHER_DATA_DIR="$HOME/data"
mkdir -p "$HOME"
UV_FROZEN=false uv lock --project "$PWD" --check

echo -e "\n[1/4] Running Mechanical Verification Suite (style, schema sync, invariants, regression)..."
bash scripts/verify.sh

echo -e "\n[2/4] Performance Limits & Benchmark Regression Guard..."
$PYTHON_BIN tests/benchmarks/runner.py --check

echo -e "\n[3/4] Isolated AST Mutation Testing..."
mkdir -p "$work_dir/mutations/tests/unit"
cp -R src pyproject.toml "$work_dir/mutations/"
cp -R tests/mutation tests/conftest.py "$work_dir/mutations/tests/"
cp tests/unit/test_canonicalize.py "$work_dir/mutations/tests/unit/"
(
    export PATH="$PWD/.venv/bin:$PATH"
    cd "$work_dir/mutations"
    python3 tests/mutation/run_mutation_tests.py --target=canonicalize
)

echo -e "\n[4/4] Package Build & Asset Integrity Verification..."
uv build --out-dir "$work_dir/dist"
export WHEEL_DIR="$work_dir/dist"
$PYTHON_BIN -c "
import zipfile, glob, sys, os

wheels = glob.glob(os.path.join(os.environ['WHEEL_DIR'], '*.whl'))
if not wheels:
    print('[-] Error: No wheel found in dist/')
    sys.exit(1)

wheel = wheels[0]
with zipfile.ZipFile(wheel, 'r') as z:
    names = set(z.namelist())

bundle = 'ether/_bundled_tools'
required_assets = [
    'ether/assets/wordlists/minimal.txt',
    f'{bundle}/bundle_lock.json',
    *[f'{bundle}/{tool}/manifest.toml'
      for tool in ('nmap', 'nuclei', 'ffuf', 'http_probe', 'dnspython')],
]

missing = [w for w in required_assets if w not in names]
if missing:
    print(f'[-] Error: Built wheel is missing required bundled assets: {missing}')
    sys.exit(1)

print(f'[+] Wheel verification passed: {wheel}')
print(f'[+] All {len(required_assets)} required bundled assets & tool manifests verified in wheel.')
"

uv venv --python "$PYTHON_BIN" "$work_dir/venv"
uv pip install --python "$work_dir/venv/bin/python" "$work_dir"/dist/*.whl
smoke="$PWD/scripts/smoke_wheel.py"
(
    mkdir "$work_dir/smoke"
    cd "$work_dir/smoke"
    "$work_dir/venv/bin/python" -I "$smoke"
)
echo "Local release preflight passed. Check hosted CI and release blockers before publication."
