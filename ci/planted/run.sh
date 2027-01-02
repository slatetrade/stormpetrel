#!/usr/bin/env bash
set -euo pipefail

# Applies each planted-mistake patch one by one and verifies that the target
# unit's test suite catches it (compiles cleanly and reports `test result: FAILED.`).
# Shipping files contain no planted mistakes or fault switches.

ALL_UNITS=(ids params end-a paths-a mtu tables nobody attempts-a streams-plus received-plus received-plus-packet)

unit_filter() {
  case "$1" in
    ids)          echo "connection::ids::tests::" ;;
    params)       echo "connection::parameters::tests::" ;;
    end-a)        echo "connection::end::tests::" ;;
    paths-a)      echo "connection::paths::tests::" ;;
    mtu)          echo "connection::mtu::tests::" ;;
    tables)       echo "endpoint::table::tests::" ;;
    nobody)       echo "endpoint::nobody::tests::" ;;
    attempts-a)   echo "endpoint::attempts::tests::" ;;
    streams-plus)         echo "stream::tests::streams_plus::" ;;
    received-plus)        echo "received::tests::" ;;
    received-plus-packet) echo "connection::packet::tests::every_row::" ;;
    *)
      echo "error: unknown unit '$1' (expected one of: ${ALL_UNITS[*]} all)" >&2
      return 2
      ;;
  esac
}

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
patches_dir="$script_dir"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --patches-dir)
      if [ "$#" -lt 2 ]; then
        echo "usage: $0 [--patches-dir <dir>] [unit ...]" >&2
        exit 2
      fi
      patches_dir="$2"
      shift 2
      ;;
    -h|--help)
      echo "usage: $0 [--patches-dir <dir>] [unit ...]"
      echo "units: ${ALL_UNITS[*]} all"
      exit 0
      ;;
    --)
      shift
      break
      ;;
    -*)
      echo "error: unknown option '$1'" >&2
      exit 2
      ;;
    *)
      break
      ;;
  esac
done

if [ "$#" -eq 0 ]; then
  units=("${ALL_UNITS[@]}")
else
  units=()
  for arg in "$@"; do
    if [ "$arg" = "all" ]; then
      units=("${ALL_UNITS[@]}")
      break
    fi
    unit_filter "$arg" >/dev/null
    units+=("$arg")
  done
fi

applied_patch=""
tmp_log=""
cleanup() {
  if [ -n "$applied_patch" ]; then
    git apply -R "$applied_patch" >/dev/null 2>&1 || true
    applied_patch=""
  fi
  if [ -n "$tmp_log" ] && [ -f "$tmp_log" ]; then
    rm -f "$tmp_log"
    tmp_log=""
  fi
}
trap cleanup EXIT

total_patches=0
passed_red=0
failed_checks=0
summary=()

for unit in "${units[@]}"; do
  filter="$(unit_filter "$unit")"
  patch_dir="${patches_dir}/${unit}"
  if [ ! -d "$patch_dir" ]; then
    echo "::error::patch directory not found: ${patch_dir}"
    exit 2
  fi

  shopt -s nullglob
  patches=("${patch_dir}"/*.patch)
  shopt -u nullglob
  if [ "${#patches[@]}" -eq 0 ]; then
    echo "::error::no patches found in ${patch_dir}"
    exit 2
  fi

  echo "::group::baseline (${unit}: ${filter})"
  tmp_log="$(mktemp)"
  set +e
  RUSTFLAGS="" cargo test -p stormpetrel-proto --all-features --lib -- "$filter" >"$tmp_log" 2>&1
  base_rc=$?
  set -e
  cat "$tmp_log"
  if [ "$base_rc" -ne 0 ]; then
    echo "::error::baseline failed for ${unit} (exit ${base_rc})"
    rm -f "$tmp_log"
    tmp_log=""
    echo "::endgroup::"
    exit 1
  fi
  if grep -q '^running 0 tests$' "$tmp_log" || ! grep -qE '^test result: ok\. [1-9][0-9]* passed; 0 failed;' "$tmp_log"; then
    echo "::error::baseline ran zero tests for ${unit} (filter: ${filter})"
    rm -f "$tmp_log"
    tmp_log=""
    echo "::endgroup::"
    exit 1
  fi
  rm -f "$tmp_log"
  tmp_log=""
  echo "::endgroup::"

  for patch in "${patches[@]}"; do
    total_patches=$((total_patches + 1))
    name="${unit}/$(basename "$patch")"
    echo "::group::planted ${name}"

    if ! git apply --check "$patch"; then
      echo "::error::${name} failed to apply cleanly"
      failed_checks=$((failed_checks + 1))
      summary+=("FAIL(apply)  ${name}")
      echo "::endgroup::"
      continue
    fi

    git apply "$patch"
    applied_patch="$patch"

    tmp_log="$(mktemp)"
    set +e
    RUSTFLAGS="" cargo test -p stormpetrel-proto --all-features --lib --no-fail-fast -- "$filter" >"$tmp_log" 2>&1
    rc=$?
    set -e

    git apply -R "$patch"
    applied_patch=""

    if [ "$rc" -eq 0 ]; then
      cat "$tmp_log"
      echo "::error::${name} did not turn any test red (exit 0)"
      failed_checks=$((failed_checks + 1))
      summary+=("FAIL(green)  ${name}")
    elif ! grep -q '^test result: FAILED\.' "$tmp_log"; then
      cat "$tmp_log"
      echo "::error::${name} failed to build or aborted instead of failing a test (exit ${rc})"
      failed_checks=$((failed_checks + 1))
      summary+=("FAIL(build)  ${name}")
    else
      failed_tests="$(grep -E '^test .* FAILED$' "$tmp_log" | sed -E 's/^test (.*) \.\.\. FAILED$/\1/' | paste -sd ', ' -)"
      echo "RED OK: ${name} -> ${failed_tests}"
      passed_red=$((passed_red + 1))
      summary+=("RED OK       ${name} -> ${failed_tests}")
    fi

    rm -f "$tmp_log"
    tmp_log=""
    echo "::endgroup::"
  done
done

echo ""
echo "=== Planted mistake summary (${passed_red}/${total_patches} red) ==="
for line in "${summary[@]}"; do
  echo "  ${line}"
done

if [ "$total_patches" -eq 0 ] || [ "$failed_checks" -ne 0 ]; then
  exit 1
fi
