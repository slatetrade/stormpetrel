#!/usr/bin/env bash
#
# Self-test for `ci/perf/compare.py` and `ci/perf/icount.py` over synthetic readings.
#
#     ci/perf/compare_selftest.sh

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python="${PYTHON:-python3}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
failures=0

reading() {
  "$python" - "$@" <<'PY'
import json, sys
path, settings = sys.argv[1], sys.argv[2:]
rows = {
    "quic_short_header": "wire",
    "quic_stream_frame": "wire",
    "quic_ack_1": "wire",
    "quic_ack_8": "wire",
    "quic_ack_64": "wire",
}
options = {"n": "10", "arch": "x86_64", "data": "1", "kind": "icount", "drop": "", "empty": "0"}
scale, scale_hi, scale_dr, broken, spread, drspread, row_n = {}, {}, {}, {}, {}, {}, {}
extra = []
for setting in settings:
    key, value = setting.split("=", 1)
    if key == "add":
        extra.append(value)
    elif key in options:
        options[key] = value
    elif key.endswith("!"):
        broken[key[:-1]] = value
    elif key.endswith(".hi"):
        scale_hi[key[:-3]] = float(value)
    elif key.endswith(".dr"):
        scale_dr[key[:-3]] = float(value)
    elif key.endswith(".spread"):
        spread[key[:-7]] = float(value)
    elif key.endswith(".n"):
        row_n[key[:-2]] = int(value)
    elif key.endswith(".drspread"):
        drspread[key[:-9]] = float(value)
    else:
        scale[key] = float(value)
n, data = int(options["n"]), options["data"] == "1"
workloads = {}
if options["empty"] != "1":
    all_rows = dict(rows)
    for name in extra:
        all_rows[name] = "recovery"
    for name, family in all_rows.items():
        if name == options["drop"]:
            continue
        k = scale.get(name, 1.0)
        row = {"family": family, "lo_size": 4, "hi_size": 8,
               "lo": 100000.0 * k, "hi": 200000.0 * k * scale_hi.get(name, 1.0), "not_measured": None}
        if options["kind"] == "icount":
            row.update({"lo_spread": 0.0, "hi_spread": spread.get(name, 0.0), "n": row_n.get(name, n)})
            if name in row_n:
                row["first"] = {"n": n, "spread": 0.4496}
            for size, ir in (("lo", 100000.0), ("hi", 200000.0)):
                row[f"{size}_dr"] = ir / 3 * k * scale_dr.get(name, 1.0) if data else None
                row[f"{size}_dw"] = ir / 5 * k if data else None
                row[f"{size}_dr_spread"] = drspread.get(name, 0.0) if size == "hi" else 0.0
                row[f"{size}_dw_spread"] = 0.0
            if name in broken:
                row.update({"lo": None, "lo_spread": None, "not_measured": broken[name]})
        workloads[name] = row
if options["kind"] == "icount":
    document = {"instrument": "icount", "unit": "Ir/iter", "iterations": n,
                "points": [n, 2 * n, 3 * n], "escalation": 4, "data": data,
                "host": {"image": "ubuntu-24.04", "os": "Ubuntu 24.04.3 LTS",
                         "arch": options["arch"], "cpu": "AMD EPYC 7763", "valgrind": "valgrind-3.22.0"},
                "workloads": workloads}
else:
    document = {"instrument": options["kind"], "unit": "bytes", "rounds": 1, "workloads": workloads}
json.dump(document, open(path, "w"), indent=1)
PY
}

J1=(--j1-rows quic_ack_8,quic_ack_64 --j1-threshold 0.5 --spread-share 0.25)

run() {
  rm -f "$tmp/summary.md" "$tmp/outcome"
  set +e
  out="$("$python" "$here/compare.py" "$@" --summary "$tmp/summary.md" --outcome "$tmp/outcome" 2>&1)"
  rc=$?
  set -e
  if [ -f "$tmp/summary.md" ]; then out="$out"$'\n'"$(cat "$tmp/summary.md")"; fi
  if [ -f "$tmp/outcome" ]; then out="$out"$'\n'"outcome: $(cat "$tmp/outcome")"; fi
}

verdict() {
  local name="$1" want_exit="$2"
  if [ "$rc" -ne "$want_exit" ]; then
    echo "FAIL $name: exit $rc, expected $want_exit"
    printf '%s\n' "$out" | sed 's/^/    /'
    failures=$((failures + 1))
    return 1
  fi
}

check() {
  local name="$1" want_exit="$2" want_text="$3"
  shift 4
  run "$@"
  verdict "$name" "$want_exit" || return 0
  case "$out" in
    *"$want_text"*) echo "ok   $name" ;;
    *)
      echo "FAIL $name: does not say: $want_text"
      printf '%s\n' "$out" | sed 's/^/    /'
      failures=$((failures + 1))
      ;;
  esac
}

check_absent() {
  local name="$1" want_exit="$2" forbidden="$3"
  shift 4
  run "$@"
  verdict "$name" "$want_exit" || return 0
  case "$out" in
    *"$forbidden"*)
      echo "FAIL $name: says what it must not: $forbidden"
      printf '%s\n' "$out" | sed 's/^/    /'
      failures=$((failures + 1))
      ;;
    *) echo "ok   $name" ;;
  esac
}

count() {
  local base="$1" head="$2"
  shift 2
  printf '%s\n' --kind icount --base "$tmp/$base.json" --head "$tmp/$head.json" \
    --threshold 1.0 --ratio-tolerance 0.15 "${J1[@]}" "$@"
}

reading "$tmp/base.json"
reading "$tmp/empty_base.json" empty=1
reading "$tmp/same.json"
reading "$tmp/with_new.json" add=quic_recovery_ack_1000
reading "$tmp/with_new_and_reg.json" add=quic_recovery_ack_1000 quic_short_header=1.02
reading "$tmp/down.json" quic_short_header=0.9
reading "$tmp/up2.json" quic_short_header=1.02
reading "$tmp/up08.json" quic_short_header=1.008
reading "$tmp/law.json" quic_short_header.hi=1.2
reading "$tmp/j1_08.json" quic_ack_64=1.008
reading "$tmp/j1_03.json" quic_ack_64=1.003
reading "$tmp/j1_2.json" quic_ack_64=1.02
reading "$tmp/broken.json" "quic_stream_frame!=head side, lo: callgrind exited 101 at n=20"
reading "$tmp/n16.json" n=16
reading "$tmp/short.json" drop=quic_short_header
reading "$tmp/dr.json" quic_stream_frame.dr=1.05
reading "$tmp/ironly.json" data=0
reading "$tmp/arm.json" arch=aarch64
reading "$tmp/arm_base.json" arch=aarch64
reading "$tmp/alloc_base.json" kind=alloc
reading "$tmp/alloc_up2.json" kind=alloc quic_short_header=1.02
reading "$tmp/alloc_with_new.json" kind=alloc add=quic_recovery_ack_1000
reading "$tmp/alloc_with_new_and_reg.json" kind=alloc add=quic_recovery_ack_1000 quic_short_header=1.02
reading "$tmp/spread_wide.json" quic_short_header.spread=0.44958345
reading "$tmp/spread_ok.json" quic_short_header.spread=0.18051854
reading "$tmp/spread_j1_real.json" quic_ack_64.spread=0.04974175
reading "$tmp/spread_j1_wide.json" quic_ack_64.spread=0.2
reading "$tmp/spread_same_wide.json" quic_short_header.spread=0.2
reading "$tmp/drspread.json" quic_stream_frame.dr=1.05 quic_stream_frame.drspread=0.3
reading "$tmp/again_base.json" quic_short_header.n=40
reading "$tmp/again_ok.json" quic_short_header.n=40 quic_short_header.spread=0.1124
reading "$tmp/again_wide.json" quic_short_header.n=40 quic_short_header.spread=0.3

echo "Perf-accept: icount/quic_short_header +3% the extra instructions buy the fix" > "$tmp/icount_ok.txt"
echo "Perf-accept: icount/quic_short_header +1.5% a ceiling below the delta" > "$tmp/icount_low.txt"
echo "Perf-accept: quic_short_header +3% written for the clock" > "$tmp/bare.txt"
echo "Perf-accept: icount/quic_short_header +3%" > "$tmp/noreason.txt"
echo "Perf-accept: wall/quic_short_header +3% an instrument with no scope" > "$tmp/badscope.txt"

check "identical counts pass" 0 "no workload over its threshold" -- $(count base same)
check "an improvement passes and is reported" 0 "-10.000%" -- $(count base down)
check "a regression over the threshold fails" 1 "::error::quic_short_header (icount)" -- $(count base up2)
check "the failure names the unit" 1 "Ir/iter" -- $(count base up2)
check "a regression under the threshold passes" 0 "no workload over its threshold" -- $(count base up08)
check "a change of law fails" 1 "LAW CHANGED" -- $(count base law)

# Missing-from-base rows: say "not measured" and do not fail.
check "a new row absent from base passes as not measured" 0 \
  '| `quic_recovery_ack_1000` | recovery | - | 100,000 | - | 200,000 | - | - | - | 2.000 | 10 | 0.000% | not measured — not in base |' -- \
  $(count base with_new)
check "an empty base marks every row not measured and passes" 0 \
  "outcome: all 5 row(s) not in base (not measured)" -- $(count empty_base same)
check "a shared row regression still fails beside a new row" 1 \
  "::error::quic_short_header (icount)" -- $(count base with_new_and_reg)
check "a row dropped from head is still refused" 1 \
  "outcome: NOT MEASURED: the two sides measured" -- $(count base short)
check "a new alloc row absent from base passes as not measured" 0 \
  '| `quic_recovery_ack_1000` | recovery | - | 100,000 | - | 200,000 | - | - | - | 2.000 | not measured — not in base |' -- \
  --kind alloc --base "$tmp/alloc_base.json" --head "$tmp/alloc_with_new.json" \
  --threshold 1.0 --ratio-tolerance 0.15
check "a shared alloc row regression still fails beside a new row" 1 \
  "::error::quic_short_header (alloc)" -- \
  --kind alloc --base "$tmp/alloc_base.json" --head "$tmp/alloc_with_new_and_reg.json" \
  --threshold 1.0 --ratio-tolerance 0.15

check "an icount/ acceptance above the delta passes" 0 "accepted (<= +3%)" -- \
  $(count base up2) --accept-file "$tmp/icount_ok.txt"
check "it prints its reason" 0 "the extra instructions buy the fix" -- \
  $(count base up2) --accept-file "$tmp/icount_ok.txt"
check "a ceiling below the delta still fails" 1 "::error::quic_short_header (icount)" -- \
  $(count base up2) --accept-file "$tmp/icount_low.txt"
check "a bare trailer does not license a count" 1 "::error::quic_short_header (icount)" -- \
  $(count base up2) --accept-file "$tmp/bare.txt"
check "the trailer it offers is scoped" 1 "Perf-accept: icount/quic_short_header" -- \
  $(count base up2)
check "an icount/ trailer does not license the allocation gate" 1 "::error::quic_short_header (alloc)" -- \
  --kind alloc --base "$tmp/alloc_base.json" --head "$tmp/alloc_up2.json" --threshold 1.0 \
  --ratio-tolerance 0.15 --accept-file "$tmp/icount_ok.txt"
check "a bare trailer still licenses the allocation gate" 0 "accepted (<= +3%)" -- \
  --kind alloc --base "$tmp/alloc_base.json" --head "$tmp/alloc_up2.json" --threshold 1.0 \
  --ratio-tolerance 0.15 --accept-file "$tmp/bare.txt"
check "an acceptance with no reason is refused" 1 "cannot read this as an acceptance" -- \
  $(count base up2) --accept-file "$tmp/noreason.txt"
check "an acceptance with an unknown scope is refused" 1 "cannot read this as an acceptance" -- \
  $(count base up2) --accept-file "$tmp/badscope.txt"
check "an icount/ trailer does not license a change of law" 1 "LAW CHANGED" -- \
  $(count base law) --accept-file "$tmp/icount_ok.txt"

check "a row NOT MEASURED fails" 1 "::error::quic_stream_frame (icount): NOT MEASURED" -- \
  $(count base broken)
check "and names its side" 1 "head side, lo: callgrind exited 101" -- $(count base broken)
check "and stays in the table" 1 '| `quic_stream_frame` | wire | - |' -- $(count base broken)
check "and is in the outcome" 1 "outcome: 1 of 5 NOT MEASURED: quic_stream_frame" -- \
  $(count base broken)
check "two sides read at different n are not compared" 1 \
  "outcome: NOT MEASURED: the two sides were read at different iterations (10 vs 16)" -- \
  $(count base n16)
check "a count is one file a side" 1 "a count is read once on each side" -- \
  --kind icount --base "$tmp/base.json,$tmp/same.json" --head "$tmp/same.json" \
  --threshold 1.0 --ratio-tolerance 0.15

check "a J1 row over J1 is warned about" 0 "::warning::quic_ack_64 (icount)" -- $(count base j1_08)
check "and its verdict says so" 0 "over J1 (+0.5%)" -- $(count base j1_08)
check "and its line is read where its verdict is" 0 \
  '| +0.800% | +0.800% | 2.000 | 2.000 | 10 | 0.000% | over J1 (+0.5%) |' -- $(count base j1_08)
check_absent "and is not called ok" 0 '| +0.800% | +0.800% | 2.000 | 2.000 | 10 | 0.000% | ok |' -- \
  $(count base j1_08)
check "and the outcome says so" 0 "over J1's +0.5%, a warning: quic_ack_64" -- $(count base j1_08)
check_absent "a row J1 does not read gets no J1 warning" 0 "::warning::" -- $(count base up08)
check_absent "a J1 row inside J1 gets none" 0 "::warning::" -- $(count base j1_03)
check "a J1 row over the threshold is a regression" 1 "::error::quic_ack_64" -- $(count base j1_2)
check_absent "and is not also a J1 warning" 1 "::warning::" -- $(count base j1_2)
check "a J1 row the readings do not hold is refused" 1 "--j1-rows names ['nope']" -- \
  --kind icount --base "$tmp/base.json" --head "$tmp/same.json" --threshold 1.0 \
  --ratio-tolerance 0.15 --j1-rows nope --j1-threshold 0.5

check "a reading spread past a quarter of the line is NOT MEASURED" 1 \
  "::error::quic_short_header (icount): NOT MEASURED" -- $(count base spread_wide)
check "a spread under the bound is a reading" 0 "no workload over its threshold" -- \
  $(count base spread_ok)
check "and the table shows it" 0 '| 2.000 | 2.000 | 10 | 0.181% | ok |' -- $(count base spread_ok)
check "the widest J1 spread read so far is a reading" 0 "no workload over its threshold" -- \
  $(count base spread_j1_real)
check "a J1 row is held to a quarter of J1's line" 1 \
  "past the 0.125% a reading against the +0.5% line may spread" -- $(count base spread_j1_wide)
check "the same spread on a row J1 does not read is a reading" 0 "no workload over its threshold" \
  -- $(count base spread_same_wide)
check "a read or write reading spread past the bound is not shown" 0 \
  '| `quic_stream_frame` | +5.000% | - | +0.000% | +0.000% | +3.125% | - |' -- $(count base drspread)

check "a row read again under its bound is a reading" 0 "no workload over its threshold" -- \
  $(count again_base again_ok)
check "and the table says it was read at n = 40" 0 '| 2.000 | 2.000 | 40 | 0.112% | ok |' -- \
  $(count again_base again_ok)
check "a row read again and past its bound still is NOT MEASURED" 1 \
  "head side, hi: its halves read 0.300% apart at n=40, after 0.450% at n=10, past the 0.25%" -- \
  $(count again_base again_wide)
check "two sides read at different n are not compared on that row" 1 \
  "the two sides read it at different n (10 and 40)" -- $(count base again_ok)

check "reads and writes are shown" 0 "#### Reads and writes, advisory" -- $(count base dr)
check "with the change" 0 '| `quic_stream_frame` | +5.000% | +5.000% | +0.000% | +0.000% |' -- \
  $(count base dr)
check "instructions only says so" 0 "**Instructions only**" -- $(count ironly ironly)
check_absent "and shows no table of them" 0 "Reads and writes, advisory" -- $(count ironly ironly)

check "the heading names the image, valgrind and the CPU" 0 \
  "Ubuntu 24.04.3 LTS, x86_64, CPU AMD EPYC 7763, valgrind-3.22.0" -- $(count base same)
check "an x86 table says valgrind runs the AVX2 and SSE paths" 0 "its AVX2 and SSE paths" -- \
  $(count base same)
check "an ARM table says nothing of AVX2" 0 "No drift sample exists for these rows" -- \
  $(count arm_base arm)
check_absent "and says nothing of AVX2" 0 "AVX2" -- $(count arm_base arm)

callgrind_file() {
  {
    printf '# callgrind format\nversion: 1\ncreator: callgrind-3.26.0\n'
    printf 'events: Ir Dr Dw I1mr D1mr D1mw ILmr DLmr DLmw\n'
    printf 'summary: %s\n\n\nfn=(1) main\n16 %s\n' "$2" "$2"
    if [ "$3" != none ]; then
      printf 'totals: %s\n' "$3"
    fi
  } > "$1"
}

read_check() {
  local name="$1" want="$2" got
  set +e
  got="$("$python" -I -B -c '
import sys
sys.path.insert(0, sys.argv[1])
import icount
try:
    print(icount.parse_callgrind(sys.argv[2])["Ir"])
except ValueError as error:
    print(f"refused: {error}")
' "$here" "$3" 2>&1)"
  set -e
  case "$want:$got" in
    "refused:refused: "* | "$got:$got") echo "ok   $name" ;;
    *)
      echo "FAIL $name: read $got, expected $want"
      failures=$((failures + 1))
      ;;
  esac
}

x86_small="63499790 17351860 10981110 247175 477544 123896 5647 2729 25054"
x86_large="63499792 17351860 10981110 247175 477544 123896 5647 2729 25054"
arm_small="58698820 15700261 10322629 625841 605466 175858 21029 418552 109501"
arm_large="58698830 15700262 10322631 625843 605466 175858 21031 418552 109501"
callgrind_file "$tmp/x86.out" "$x86_small" "$x86_large"
callgrind_file "$tmp/arm.out" "$arm_small" "$arm_large"
callgrind_file "$tmp/cut.out" "$x86_small" none
callgrind_file "$tmp/far.out" "$x86_small" \
  "63500790 17351860 10981110 247175 477544 123896 5647 2729 25054"
callgrind_file "$tmp/edge.out" "$x86_small" \
  "63499854 17351924 10981174 247239 477608 123960 5711 2793 25118"
callgrind_file "$tmp/short.out" "63499790 17351860" "63499792 17351860"

read_check "x86 lines 2 Ir apart read as summary:" 63499790 "$tmp/x86.out"
read_check "aarch64 lines read as summary:" 58698820 "$tmp/arm.out"
read_check "a gap of the slack exactly reads" 63499790 "$tmp/edge.out"
read_check "trailing events left out read as zero" 63499790 "$tmp/short.out"
read_check "a file with no totals: line was cut short" refused "$tmp/cut.out"
read_check "a totals: line far from summary: is refused" refused "$tmp/far.out"

if [ "$failures" -ne 0 ]; then
  echo "::error::compare.py self-test: $failures case(s) failed"
  exit 1
fi
echo "compare.py self-test: all cases behaved as required"
