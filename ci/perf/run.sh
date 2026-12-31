#!/usr/bin/env bash
#
# The performance gates: this branch's peak allocation, wall clock and instruction counts against
# its merge-base's.
#
# ── USAGE ───────────────────────────────────────────────────────────────────────────────────
#
#     ci/perf/run.sh <base-ref>         # compare HEAD against its merge-base with <base-ref>
#     ci/perf/run.sh --against <rev>    # compare HEAD against <rev> ITSELF, not a merge-base
#     ci/perf/run.sh --self             # compare HEAD against ITSELF: the gates' own noise floor
#
# Environment: PERF_ALLOC_THRESHOLD, PERF_ALLOC_RATIO, PERF_WALL_THRESHOLD, PERF_WALL_RATIO,
# PERF_ICOUNT_THRESHOLD, PERF_ICOUNT_RATIO, PERF_ICOUNT_J1, PERF_ICOUNT_SPREAD, PERF_ICOUNT_N,
# PERF_ICOUNT_TIMEOUT, PERF_ICOUNT_JOBS, PERF_ICOUNT_DATA, PERF_ICOUNT_FAMILIES, PERF_FEATURES,
# PERF_RUNNER_IMAGE, PERF_ROUNDS, PERF_INNER_ROUNDS, PERF_WORK, PERF_ONLY, PERF_LOCK.

set -euo pipefail

: "${PERF_ALLOC_THRESHOLD:=1.0}"
: "${PERF_ALLOC_RATIO:=0.15}"
: "${PERF_WALL_THRESHOLD:=12.0}"
: "${PERF_WALL_RATIO:=0.40}"
: "${PERF_ICOUNT_THRESHOLD:=1.0}"
: "${PERF_ICOUNT_RATIO:=0.15}"
: "${PERF_ICOUNT_J1:=0.5}"
icount_j1_rows=""
: "${PERF_ICOUNT_SPREAD:=0.25}"
: "${PERF_ICOUNT_N:=10}"
: "${PERF_ICOUNT_TIMEOUT:=600}"
: "${PERF_ICOUNT_JOBS:=}"
: "${PERF_ICOUNT_DATA:=yes}"
: "${PERF_ICOUNT_FAMILIES:=}"
: "${PERF_FEATURES:=}"
: "${PERF_ROUNDS:=4}"
: "${PERF_INNER_ROUNDS:=5}"
: "${PERF_WORK:=${RUNNER_TEMP:-/tmp}/stormpetrel-perf}"
: "${PERF_ONLY:=alloc,wall}"

perf_package=perf
perf_targets=(peak_alloc wall_clock)

codegen_units=16
if [ "$PERF_ONLY" = icount ]; then
  codegen_units=1
fi
profile_pin=(
  opt-level=3
  codegen-units="$codegen_units"
  lto=false
  debug=false
  debug-assertions=false
  overflow-checks=false
  incremental=false
)

perf_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(git rev-parse --show-toplevel)"
cd "$repo"

pin_env=(CARGO_INCREMENTAL=0)
pin_keys=()
for setting in "${profile_pin[@]}"; do
  key="${setting%%=*}"
  pin_keys+=("$key")
  key="${key//-/_}"
  pin_env+=("CARGO_PROFILE_BENCH_$(printf '%s' "$key" | tr '[:lower:]' '[:upper:]')=${setting#*=}")
done
bench_args=()
for target in "${perf_targets[@]}"; do
  bench_args+=(--bench "$target")
done

outcome="NOT MEASURED: the run stopped before it compared anything; the log above says where"

headline() {
  local code=$?
  echo
  if [ "$code" -eq 0 ]; then
    echo "perf: $outcome"
  else
    echo "::error::perf: $outcome"
  fi
  if [ -s "$PERF_WORK/summary.md" ]; then
    echo
    cat "$PERF_WORK/summary.md"
  fi
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      printf '**perf: %s**\n\n' "$outcome"
      if [ -s "$PERF_WORK/summary.md" ]; then
        cat "$PERF_WORK/summary.md"
      fi
    } >> "$GITHUB_STEP_SUMMARY"
  fi
}

not_comparable() {
  outcome="NOT MEASURED: the two revisions are not comparable by this instrument: $1"
  exit 1
}

stop() {
  outcome="NOT MEASURED: $1"
  exit 1
}

base_has_perf=1

materialise_head() {
  local head_sha="$1"
  rm -rf "$PERF_WORK/head"
  mkdir -p "$PERF_WORK/head"
  git archive "$head_sha" | tar -x -m -C "$PERF_WORK/head"
  ( cd "$PERF_WORK/head" && cargo metadata --no-deps --format-version 1 ) \
    > "$PERF_WORK/head.metadata.json" \
    || stop "cargo cannot read the head's manifests"
}

materialise_base() {
  local base_sha="$1" overlay="$2" file note status=0
  rm -rf "$PERF_WORK/base"
  mkdir -p "$PERF_WORK/base"
  git archive "$base_sha" | tar -x -m -C "$PERF_WORK/base"
  if ! ( cd "$PERF_WORK/base" && cargo metadata --no-deps --format-version 1 ) \
    > "$PERF_WORK/base.metadata.json"; then
    not_comparable "cargo cannot read the merge-base's manifests"
  fi

  if [ "$overlay" -eq 1 ]; then
    python3 "$perf_dir/sides.py" instrument \
      "$PERF_WORK/head" "$PERF_WORK/head.metadata.json" \
      "$PERF_WORK/base" "$PERF_WORK/base.metadata.json" \
      "$perf_package" "${perf_targets[@]}" > "$PERF_WORK/instrument.txt" || status=$?
    if [ "$status" -ne 0 ]; then
      cat "$PERF_WORK/instrument.txt"
      if [ "$status" -eq 3 ]; then
        not_comparable "the merge-base does not declare the two bench targets where the head does"
      fi
      stop "the instrument's files could not be derived from the head's bench sources"
    fi

    echo "perf: the base side is the merge-base's own tree, and laid over it from the head:"
    while IFS= read -r file; do
      if [ ! -e "$PERF_WORK/base/$file" ]; then
        note="added    "
      elif cmp -s "$PERF_WORK/head/$file" "$PERF_WORK/base/$file"; then
        note="identical"
      else
        note="replaced "
      fi
      mkdir -p "$PERF_WORK/base/$(dirname "$file")"
      cp "$PERF_WORK/head/$file" "$PERF_WORK/base/$file"
      echo "perf:   $note  $file"
    done < "$PERF_WORK/instrument.txt"
  else
    echo "perf: the base side uses its own perf sources (new head rows will read 'not measured')"
  fi

  status=0
  python3 "$perf_dir/sides.py" profile "$PERF_WORK/base" "$PERF_WORK/head" "${pin_keys[@]}" \
    || status=$?
  if [ "$status" -eq 3 ]; then
    not_comparable "the two trees declare a build-profile setting the pin cannot override"
  elif [ "$status" -ne 0 ]; then
    stop "the two trees' profile declarations could not be read"
  fi
}

resolve_locks() {
  local host
  host="$(rustc -vV | sed -n 's/^host: //p')"
  if [ -n "${PERF_LOCK:-}" ] && [ -r "${PERF_LOCK}" ]; then
    echo "perf: using the caller's lock: $PERF_LOCK"
    cp "$PERF_LOCK" "$PERF_WORK/head/Cargo.lock"
  elif [ -r "$repo/Cargo.lock" ]; then
    echo "perf: using the working tree's already-resolved Cargo.lock"
    cp "$repo/Cargo.lock" "$PERF_WORK/head/Cargo.lock"
  else
    echo "perf: no lock to start from; resolving one"
    ( cd "$PERF_WORK/head" && cargo generate-lockfile --quiet ) \
      || stop "no lock could be resolved for the head's manifests"
  fi
  ( cd "$PERF_WORK/head" \
    && cargo metadata --format-version 1 --filter-platform "$host" > /dev/null ) \
    || stop "the head's dependencies could not be resolved"
  if [ "$base_has_perf" -eq 1 ]; then
    resolve_base_lock "$host"
  fi
}

resolve_base_lock() {
  local host="$1"
  cp "$PERF_WORK/head/Cargo.lock" "$PERF_WORK/base/Cargo.lock"
  ( cd "$PERF_WORK/base" \
    && cargo metadata --format-version 1 --filter-platform "$host" > /dev/null ) \
    || stop "the merge-base's dependencies could not be resolved from the head's lock"
  python3 "$perf_dir/sides.py" lock "$PERF_WORK/base/Cargo.lock" "$PERF_WORK/head/Cargo.lock"
}

build_side() {
  local side="$1"
  local dir="$PERF_WORK/$side"
  local feature_args=()
  if [ -n "$PERF_FEATURES" ]; then
    if [ "$side" = head ]; then
      feature_args=(--features "$PERF_FEATURES")
    else
      local missing="" status=0
      missing="$(python3 "$perf_dir/sides.py" has-features \
        "$PERF_WORK/base.metadata.json" "$perf_package" "$PERF_FEATURES")" || status=$?
      if [ "$status" -eq 0 ]; then
        feature_args=(--features "$PERF_FEATURES")
      elif [ "$status" -eq 3 ]; then
        echo "perf: base's $perf_package manifest does not declare feature(s) ($missing); comparing head (--features $PERF_FEATURES) against base's default build"
      else
        stop "could not read the merge-base's declared features"
      fi
    fi
  fi
  ( cd "$dir" \
    && env CARGO_TARGET_DIR="$PERF_WORK/target-$side" \
       RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$dir=/stormpetrel" \
       "${pin_env[@]}" \
       cargo build --locked -p "$perf_package" "${bench_args[@]}" \
         ${feature_args[@]+"${feature_args[@]}"} \
         --profile bench --message-format=json-render-diagnostics \
         > "$PERF_WORK/$side.build.json" )
}

compiled() {
  local status=0
  python3 "$perf_dir/sides.py" compiled "$1" "$PERF_WORK/$1" "$PERF_WORK/$1.build.json" \
    "${perf_targets[@]}" || status=$?
  if [ "$status" -eq 3 ]; then
    stop "the $1 side did not compile its own packages, so nothing was measured"
  elif [ "$status" -ne 0 ]; then
    stop "the $1 side's build messages could not be read"
  fi
}

resolve_against() {
  case "$1" in
    '' | -* | *[!A-Za-z0-9._/@^~{}+-]*)
      stop "--against takes a revision, a hash, a tag or a branch, and this is not spelled like one"
      ;;
  esac
  base="$(git rev-parse --verify --quiet "$1^{commit}" \
    || git rev-parse --verify --quiet "refs/remotes/origin/$1^{commit}" || true)"
  if [ -z "$base" ]; then
    stop "\`$1\` names no commit in this checkout, as given or as origin/$1"
  fi
}

if [ "${BASH_SOURCE[0]}" != "$0" ]; then
  return 0
fi

if [ "${1:-}" = "--against" ]; then
  arguments=2
else
  arguments=1
fi
if [ "$#" -ne "$arguments" ]; then
  sed -n '/^# ── USAGE/,/^# Environment:/p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
fi

mkdir -p "$PERF_WORK"
rm -f "$PERF_WORK/summary.md" "$PERF_WORK/alloc.outcome" "$PERF_WORK/wall.outcome" \
  "$PERF_WORK/icount.outcome"
trap headline EXIT

want_alloc=0
want_wall=0
want_icount=0
if [ "$PERF_ONLY" = both ]; then
  PERF_ONLY=alloc,wall
fi
stages_left="$PERF_ONLY,"
while [ -n "$stages_left" ]; do
  stage="${stages_left%%,*}"
  stages_left="${stages_left#*,}"
  case "$stage" in
    alloc) want_alloc=1 ;;
    wall) want_wall=1 ;;
    icount) want_icount=1 ;;
    *) stop "PERF_ONLY=$PERF_ONLY is not a list of the stages alloc, wall and icount" ;;
  esac
done
stages_asked=""
for stage in alloc wall icount; do
  case "$stage" in
    alloc) wanted="$want_alloc" ;;
    wall) wanted="$want_wall" ;;
    icount) wanted="$want_icount" ;;
  esac
  if [ "$wanted" -eq 1 ]; then
    stages_asked="${stages_asked:+$stages_asked, }$stage"
  fi
done
echo "perf: stages: $stages_asked"

icount_unavailable=""
if [ "$want_icount" -eq 1 ] && ! command -v valgrind > /dev/null 2>&1; then
  icount_unavailable="valgrind is not installed on this host"
  if [ "$want_alloc" -eq 0 ] && [ "$want_wall" -eq 0 ]; then
    stop "the count stage was the only one asked for, and $icount_unavailable"
  fi
  echo "::warning::perf: the count stage will read NOT MEASURED: $icount_unavailable"
fi

if [ "$1" = "--self" ]; then
  base="$(git rev-parse HEAD)"
  mode="self-comparison"
elif [ "$1" = "--against" ]; then
  resolve_against "$2"
  mode="against $2 itself, not a merge-base"
else
  base="$(git merge-base HEAD "$(git rev-parse "$1")")"
  mode="vs merge-base"
fi

head_sha="$(git rev-parse HEAD)"
echo "perf: head $head_sha"
echo "perf: base $base ($mode)"

if ! git cat-file -e "$base:perf/Cargo.toml" 2>/dev/null; then
  base_has_perf=0
  if [ "$want_alloc" -eq 1 ] || [ "$want_wall" -eq 1 ]; then
    not_comparable "the merge-base predates the perf member"
  fi
  echo "perf: the merge-base predates the perf member; counting head rows with base 'not measured'"
fi

materialise_head "$head_sha"
if [ "$base_has_perf" -eq 1 ]; then
  materialise_base "$base" 1
fi
echo "perf: the build profile, pinned for both sides: ${pin_env[*]}"
resolve_locks

outcome="NOT MEASURED: the head side did not build"
build_side head || {
  echo "::error::the head side did not build."
  exit 1
}
compiled head

wall_head="$(python3 "$perf_dir/exe_path.py" "$PERF_WORK/head.build.json" wall_clock)"
alloc_head="$(python3 "$perf_dir/exe_path.py" "$PERF_WORK/head.build.json" peak_alloc)"
wall_base="none"
alloc_base=""

if [ "$base_has_perf" -eq 1 ]; then
  outcome="NOT MEASURED: the base side did not build"
  if ! build_side base; then
    if [ "$want_icount" -eq 1 ] && [ "$want_alloc" -eq 0 ] && [ "$want_wall" -eq 0 ]; then
      echo "perf: base failed to build with head's perf overlay; rebuilding base with its own perf sources"
      materialise_base "$base" 0
      host="$(rustc -vV | sed -n 's/^host: //p')"
      resolve_base_lock "$host"
      build_side base || {
        echo "::error::the base side did not build even with its own perf sources."
        exit 1
      }
    else
      echo "::error::the base side did not build."
      exit 1
    fi
  fi
  compiled base
  python3 "$perf_dir/sides.py" features \
    "$PERF_WORK/base" "$PERF_WORK/base.build.json" "$PERF_WORK/head" "$PERF_WORK/head.build.json"
  alloc_base="$(python3 "$perf_dir/exe_path.py" "$PERF_WORK/base.build.json" peak_alloc)"
  wall_base="$(python3 "$perf_dir/exe_path.py" "$PERF_WORK/base.build.json" wall_clock)"
fi

outcome="NOT MEASURED: both sides built, but a binary was not found or did not run to the end"

git log --format=%B "$base..HEAD" | grep -E '^\s*Perf-accept:' > "$PERF_WORK/accept.txt" || true
if [ -s "$PERF_WORK/accept.txt" ]; then
  echo "perf: this branch carries acceptances:"
  sed 's/^/perf:   /' "$PERF_WORK/accept.txt"
fi

status=0

if [ "$want_alloc" -eq 1 ]; then
  echo
  echo "perf: === peak allocation ==="
  "$alloc_head" --json "$PERF_WORK/head.alloc.json" > "$PERF_WORK/head.alloc.log"
  "$alloc_head" --json "$PERF_WORK/head.alloc.repeat.json" > /dev/null
  if cmp -s "$PERF_WORK/head.alloc.json" "$PERF_WORK/head.alloc.repeat.json"; then
    echo "perf: peak bytes is bit-reproducible on this host (two readings, identical)"
  else
    echo "::warning::peak bytes is NOT bit-reproducible on this host."
    diff -u "$PERF_WORK/head.alloc.json" "$PERF_WORK/head.alloc.repeat.json" | sed 's/^/perf:   /' || true
  fi
  "$alloc_base" --json "$PERF_WORK/base.alloc.json" > "$PERF_WORK/base.alloc.log"
  python3 "$perf_dir/compare.py" \
    --kind alloc \
    --base "$PERF_WORK/base.alloc.json" \
    --head "$PERF_WORK/head.alloc.json" \
    --threshold "$PERF_ALLOC_THRESHOLD" \
    --ratio-tolerance "$PERF_ALLOC_RATIO" \
    --accept-file "$PERF_WORK/accept.txt" \
    --summary "$PERF_WORK/summary.md" \
    --outcome "$PERF_WORK/alloc.outcome" || status=1
fi

if [ "$want_wall" -eq 1 ]; then
  echo
  echo "perf: === wall clock ==="
  base_files=""
  head_files=""
  for round in $(seq 1 "$PERF_ROUNDS"); do
    "$wall_base" --rounds "$PERF_INNER_ROUNDS" --json "$PERF_WORK/base.wall.$round.json" > /dev/null
    "$wall_head" --rounds "$PERF_INNER_ROUNDS" --json "$PERF_WORK/head.wall.$round.json" > /dev/null
    base_files="${base_files:+$base_files,}$PERF_WORK/base.wall.$round.json"
    head_files="${head_files:+$head_files,}$PERF_WORK/head.wall.$round.json"
  done
  python3 "$perf_dir/compare.py" \
    --kind wall \
    --base "$base_files" \
    --head "$head_files" \
    --threshold "$PERF_WALL_THRESHOLD" \
    --ratio-tolerance "$PERF_WALL_RATIO" \
    --accept-file "$PERF_WORK/accept.txt" \
    --summary "$PERF_WORK/summary.md" \
    --outcome "$PERF_WORK/wall.outcome" || status=1
fi

if [ "$want_icount" -eq 1 ]; then
  echo
  echo "perf: === instruction counts ==="
  if [ -n "$icount_unavailable" ]; then
    echo "::error::perf: the count stage did not run: $icount_unavailable"
    echo "NOT MEASURED: $icount_unavailable" > "$PERF_WORK/icount.outcome"
    status=1
  else
    rm -rf "$PERF_WORK/icount"
    icount_status=0
    python3 "$perf_dir/icount.py" \
      --head "$wall_head" \
      --base "$wall_base" \
      --out "$PERF_WORK/icount" \
      --outcome "$PERF_WORK/icount.outcome" \
      --iterations "$PERF_ICOUNT_N" \
      --timeout "$PERF_ICOUNT_TIMEOUT" \
      --jobs "${PERF_ICOUNT_JOBS:-0}" \
      --data "$PERF_ICOUNT_DATA" \
      --families "$PERF_ICOUNT_FAMILIES" \
      --threshold "$PERF_ICOUNT_THRESHOLD" \
      --j1-rows "$icount_j1_rows" \
      --j1-threshold "$PERF_ICOUNT_J1" \
      --spread-share "$PERF_ICOUNT_SPREAD" || icount_status=$?
    if [ "$icount_status" -eq 0 ]; then
      python3 "$perf_dir/compare.py" \
        --kind icount \
        --base "$PERF_WORK/icount/base.json" \
        --head "$PERF_WORK/icount/head.json" \
        --threshold "$PERF_ICOUNT_THRESHOLD" \
        --ratio-tolerance "$PERF_ICOUNT_RATIO" \
        --j1-rows "$icount_j1_rows" \
        --j1-threshold "$PERF_ICOUNT_J1" \
        --spread-share "$PERF_ICOUNT_SPREAD" \
        --accept-file "$PERF_WORK/accept.txt" \
        --summary "$PERF_WORK/summary.md" \
        --outcome "$PERF_WORK/icount.outcome" || status=1
    else
      if [ ! -s "$PERF_WORK/icount.outcome" ]; then
        echo "NOT MEASURED: icount.py stopped with status $icount_status; the log above says why" \
          > "$PERF_WORK/icount.outcome"
      fi
      status=1
    fi
  fi
fi

stages_said=""
measured_any=0
for stage in alloc wall icount; do
  case "$stage" in
    alloc) wanted="$want_alloc" ;;
    wall) wanted="$want_wall" ;;
    icount) wanted="$want_icount" ;;
  esac
  if [ "$wanted" -ne 1 ]; then
    continue
  fi
  said="NOT MEASURED: its comparison stopped before it decided; the log above says why"
  if [ -s "$PERF_WORK/$stage.outcome" ]; then
    said="$(head -n 1 "$PERF_WORK/$stage.outcome")"
  fi
  case "$said" in
    "NOT MEASURED"*) ;;
    *) measured_any=1 ;;
  esac
  stages_said="${stages_said:+$stages_said; }$stage: $said"
done
if [ "$measured_any" -eq 1 ]; then
  outcome="measured ${head_sha:0:12} against ${base:0:12} ($mode); $stages_said"
else
  outcome="NOT MEASURED: ${head_sha:0:12} against ${base:0:12} ($mode); $stages_said"
fi
exit "$status"
