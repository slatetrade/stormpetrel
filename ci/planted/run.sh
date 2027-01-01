#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "usage: $0 <unit> <test-filter> [extra-cargo-args...]" >&2
  exit 2
fi

unit="$1"
filter="$2"
shift 2

patch_dir="ci/planted/${unit}"
if [ ! -d "$patch_dir" ]; then
  echo "error: patch directory not found: $patch_dir" >&2
  exit 2
fi

shopt -s nullglob
patches=("${patch_dir}"/*.patch)
if [ "${#patches[@]}" -eq 0 ]; then
  echo "error: no patches found in $patch_dir" >&2
  exit 2
fi

applied_patch=""
cleanup() {
  if [ -n "$applied_patch" ]; then
    git apply -R "$applied_patch" >/dev/null 2>&1 || true
    applied_patch=""
  fi
}
trap cleanup EXIT

echo "::group::baseline (${unit}: ${filter})"
RUSTFLAGS="" cargo test -p stormpetrel-proto --all-features --lib "$@" -- "$filter"
echo "::endgroup::"

passed_red=0
failed_checks=0
summary=()

for patch in "${patches[@]}"; do
  name="$(basename "$patch")"
  echo "::group::planted ${name}"
  git apply --check "$patch"
  git apply "$patch"
  applied_patch="$patch"

  log="$(mktemp)"
  set +e
  RUSTFLAGS="" cargo test -p stormpetrel-proto --all-features --lib --no-fail-fast "$@" -- "$filter" >"$log" 2>&1
  rc=$?
  set -e

  git apply -R "$patch"
  applied_patch=""

  if [ "$rc" -eq 0 ]; then
    cat "$log"
    echo "::error::${name} did not turn any test red (exit 0)"
    failed_checks=$((failed_checks + 1))
    summary+=("FAIL(green)  ${name}")
  elif ! grep -q '^test result: FAILED\.' "$log"; then
    cat "$log"
    echo "::error::${name} failed to build or aborted instead of failing a test (exit ${rc})"
    failed_checks=$((failed_checks + 1))
    summary+=("FAIL(build)  ${name}")
  else
    failed_tests="$(grep -E '^test .* FAILED$' "$log" | sed -E 's/^test (.*) \.\.\. FAILED$/\1/' | paste -sd ', ' -)"
    echo "RED OK: ${name} -> ${failed_tests}"
    passed_red=$((passed_red + 1))
    summary+=("RED OK       ${name} -> ${failed_tests}")
  fi
  rm -f "$log"
  echo "::endgroup::"
done

echo ""
echo "=== Planted mistake summary for ${unit} (${passed_red}/${#patches[@]} red) ==="
for line in "${summary[@]}"; do
  echo "  ${line}"
done

if [ "$failed_checks" -ne 0 ]; then
  exit 1
fi
