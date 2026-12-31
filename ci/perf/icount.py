#!/usr/bin/env python3
"""Count the instructions every perf workload executes, on both sides of one comparison.

Supports `--base none` (when the merge-base predates `perf`) and new rows present only in `head`:
shared rows are measured on both sides, while rows absent from `base` are measured on `head` alone
and omitted from `base.json` so `compare.py` prints their counts with verdict `not measured`.
"""

import argparse
import concurrent.futures
import json
import os
import platform
import shutil
import subprocess
import sys
import time

sys.dont_write_bytecode = True
from compare import spread_bound  # noqa: E402

NOT_MEASURED = 3
GATED = "Ir"
ADVISORY = ("Dr", "Dw")
HOST_OPTIONS = ["--sim-hints=fallback-llsc"] if platform.machine() in ("aarch64", "arm64") else []
TOTALS_SLACK = 64
ESCALATION = 4


def fail(outcome, message):
  """Stop with nothing read: the reason goes to the log and, for the run's last line, to `outcome`."""
  print(f"::error::icount: {message}")
  with open(outcome, "w", encoding="utf-8") as handle:
    handle.write(f"NOT MEASURED: {message}\n")
  sys.exit(NOT_MEASURED)


def first_line(command, prefix):
  try:
    done = subprocess.run(command, capture_output=True, text=True, timeout=60)
  except (OSError, subprocess.SubprocessError):
    return None
  for line in done.stdout.splitlines():
    line = line.strip()
    if line.startswith(prefix):
      return line[len(prefix):].strip()
  return None


def host_facts():
  cpu = first_line(["lscpu"], "Model name:")
  if not cpu:
    try:
      with open("/proc/cpuinfo", encoding="utf-8") as handle:
        for line in handle:
          if line.lower().startswith("model name"):
            cpu = line.split(":", 1)[1].strip()
            break
    except OSError:
      pass
  if not cpu:
    cpu = first_line(["sysctl", "machdep.cpu.brand_string"], "machdep.cpu.brand_string:")
  release = None
  try:
    with open("/etc/os-release", encoding="utf-8") as handle:
      for line in handle:
        if line.startswith("PRETTY_NAME="):
          release = line.split("=", 1)[1].strip().strip('"')
  except OSError:
    pass
  image = os.environ.get("PERF_RUNNER_IMAGE") or "local"
  if os.environ.get("ImageVersion"):
    image = f"{image} (image {os.environ['ImageVersion']})"
  return {
    "image": image,
    "os": release or platform.platform(),
    "arch": platform.machine(),
    "cpu": cpu or "unknown",
    "valgrind": " ".join(
      [first_line(["valgrind", "--version"], "") or "unknown"] + HOST_OPTIONS
    ),
  }


def list_rows(binary, side, outcome):
  """`{name: (family, lo, hi)}`, as the binary's own `--list` prints them."""
  try:
    done = subprocess.run([binary, "--list"], capture_output=True, text=True, timeout=120)
  except (OSError, subprocess.SubprocessError) as error:
    fail(outcome, f"the {side} side's wall_clock could not list its rows: {error}")
  if done.returncode != 0:
    tail = done.stderr.strip().splitlines()[-1:] or ["(no output)"]
    fail(
      outcome,
      f"the {side} side's wall_clock could not list its rows: exit {done.returncode}, {tail[0]}",
    )
  rows = {}
  for line in done.stdout.splitlines():
    fields = line.split()
    if len(fields) != 4 or not fields[2].isdigit() or not fields[3].isdigit():
      fail(outcome, f"the {side} side's wall_clock listed a row this cannot read: `{line}`")
    rows[fields[0]] = (fields[1], int(fields[2]), int(fields[3]))
  if not rows:
    fail(outcome, f"the {side} side's wall_clock listed no rows")
  return rows


def parse_callgrind(path):
  """`{event: total}` for one callgrind run: its `summary:` line, columns named by `events:`."""
  events, lines = None, {"summary": [], "totals": []}
  with open(path, encoding="utf-8", errors="replace") as handle:
    for line in handle:
      key = line.split(":", 1)[0]
      if key == "events":
        if events is not None:
          raise ValueError("more than one `events:` line")
        events = line.split(":", 1)[1].split()
      elif key in lines:
        lines[key].append([int(field) for field in line.split(":", 1)[1].split()])
  if events is None:
    raise ValueError("no `events:` line; callgrind's output format has changed")
  for key, found in lines.items():
    if len(found) != 1:
      cut = " — callgrind writes it last, so the file was cut short" if key == "totals" else ""
      raise ValueError(f"{len(found)} `{key}:` lines, not one{cut}")
    if len(found[0]) > len(events):
      raise ValueError(f"`{key}:` has {len(found[0])} numbers for {len(events)} events")

  def by_event(numbers):
    return dict(zip(events, numbers + [0] * (len(events) - len(numbers))))

  summary, totals = by_event(lines["summary"][0]), by_event(lines["totals"][0])
  apart = {
    event: totals[event] - summary[event]
    for event in events
    if abs(totals[event] - summary[event]) > TOTALS_SLACK
  }
  if apart:
    raise ValueError(
      f"`totals:` stands from `summary:` by {apart}, past {TOTALS_SLACK} an event: summary "
      f"{[summary[event] for event in events]}, totals {[totals[event] for event in events]}"
    )
  if GATED not in summary:
    raise ValueError(f"`events: {' '.join(events)}` has no {GATED}")
  return summary


def run_once(task, scratch, timeout, data, width):
  """One callgrind run; `{"totals": {...}}` or `{"error": "..."}`, and how long it took."""
  side, binary, name, size, n, take = task
  iterations = f"{n:0{width}d}"
  out = os.path.join(scratch, f"{side}-{size}-{iterations}-{take}.{name}.out")
  command = [
    "valgrind",
    "--tool=callgrind",
    f"--callgrind-out-file={out}",
    f"--cache-sim={'yes' if data else 'no'}",
    "--branch-sim=no",
    "--collect-systime=no",
    *HOST_OPTIONS,
    binary,
    "--only", name,
    "--size", size,
    "--iterations", iterations,
  ]
  started = time.monotonic()
  try:
    done = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
  except subprocess.TimeoutExpired:
    return {"error": f"callgrind did not finish inside {timeout:g} s at n={n}"}, timeout
  except OSError as error:
    return {"error": f"callgrind could not start at n={n}: {error}"}, 0.0
  elapsed = time.monotonic() - started
  try:
    if done.returncode != 0:
      tail = done.stderr.strip().splitlines()[-3:] or ["(no output)"]
      return {
        "error": f"callgrind exited {done.returncode} at n={n}: {' | '.join(tail)}"
      }, elapsed
    lines = done.stdout.strip().splitlines()
    said = lines[-1] if lines else ""
    if said != f"{name} {size} {n}":
      return {"error": f"the run at n={n} said `{said}`, not `{name} {size} {n}`"}, elapsed
    try:
      return {"totals": parse_callgrind(out)}, elapsed
    except (OSError, ValueError) as error:
      return {"error": f"callgrind's output at n={n} could not be read: {error}"}, elapsed
  finally:
    if os.path.exists(out):
      os.remove(out)


def per_iteration(event, runs, n):
  """`(cost, spread, None)` for one iteration in `event`, or `(None, None, why)` when there is none."""
  first, double, triple = (run[event] for run in runs[:3])
  again = runs[3][event] if len(runs) > 3 else first
  if first != again:
    return None, None, (
      f"two runs at n={n} read {first:,} and {again:,} {event}: the count is not deterministic"
    )
  early, late = double - first, triple - double
  if early <= 0 or late <= 0:
    return None, None, (
      f"{event} did not grow with n: {first:,}/{double:,}/{triple:,} at n={n}/{2 * n}/{3 * n}"
    )
  half = (triple - first) / 2
  return (triple - first) / (2 * n), abs(late - early) / half * 100.0, None


def run_all(tasks, scratch, timeout, data, width, jobs, label):
  """Every task's result, keyed by the task, the longest runs started first."""
  tasks = sorted(tasks, key=lambda task: (-task[4], task[3] != "hi"))
  results = {}
  started = time.monotonic()
  with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
    futures = {
      pool.submit(run_once, task, scratch, timeout, data, width): task for task in tasks
    }
    for done, future in enumerate(concurrent.futures.as_completed(futures), 1):
      task = futures[future]
      result, elapsed = future.result()
      results[task] = result
      side, _, name, size, point, _ = task
      state = "failed" if "error" in result else "ok"
      print(
        f"icount: {label}[{done}/{len(tasks)}] {side} {name} {size} n={point}: {state} in "
        f"{elapsed:.1f} s"
      )
  minutes, seconds = divmod(int(time.monotonic() - started), 60)
  print(f"icount: {label}{len(tasks)} callgrind runs in {minutes}m{seconds:02d}s, {jobs} at a time")
  print()
  return results


def read_row(results, side, binary, name, row, points, data, label):
  """`row` with its readings at both sizes, from the runs at `points`, printed as it goes."""
  n = points[0]
  problems = []
  for size in ("lo", "hi"):
    runs = [results[(side, binary, name, size, point, take)] for take, point in enumerate(points)]
    broken = [run["error"] for run in runs if "error" in run]
    reading, spread, problem = (None, None, broken[0]) if broken else per_iteration(
      GATED, [run["totals"] for run in runs], n
    )
    row[size] = reading
    row[f"{size}_spread"] = spread
    if problem:
      problems.append(f"{side} side, {size}: {problem}")
    shown = "NOT MEASURED" if reading is None else f"{reading:,.1f} Ir/iter ({spread:.4f}%)"
    for event in ADVISORY:
      key = f"{size}_{event.lower()}"
      value, apart, note = None, None, None
      if not broken and data:
        if all(event in run["totals"] for run in runs):
          value, apart, note = per_iteration(event, [run["totals"] for run in runs], n)
        else:
          note = f"callgrind recorded no {event}"
      row[key] = value
      row[f"{key}_spread"] = apart
      row.pop(f"{key}_note", None)
      if note:
        row[f"{key}_note"] = note
        if problem is None:
          print(f"::warning::icount {side} side: {name} at {size}, {event} not shown: {note}")
      elif value is not None:
        shown += f"  {event} {value:,.1f} ({apart:.4f}%)"
    row.pop(f"{size}_totals", None)
    if not broken:
      row[f"{size}_totals"] = {
        event: [run["totals"].get(event) for run in runs]
        for event in (GATED,) + ADVISORY
        if event in runs[0]["totals"]
      }
    print(f"icount {side}: {label}{name:<28} {size} n={n}  {shown}")
    if problem:
      print(f"::error::icount {side} side: {name} at {size} is NOT MEASURED: {problem}")
  row["n"] = n
  row["not_measured"] = "; ".join(problems) or None
  return row


def escalations(workloads, bound_of):
  """The workloads to read again at a longer baseline: a reading whose spread is past `bound_of`."""
  again = []
  for name in workloads["head"]:
    sides = [workloads["head"][name]]
    if name in workloads["base"]:
      sides.append(workloads["base"][name])
    if any(row["not_measured"] for row in sides):
      continue
    if any(
      (row.get(f"{size}_spread") or 0.0) > bound_of(name) for row in sides for size in ("lo", "hi")
    ):
      again.append(name)
  return again


def main():
  parser = argparse.ArgumentParser()
  parser.add_argument("--head", required=True, help="the head side's wall_clock")
  parser.add_argument(
    "--base", required=True, help="the base side's wall_clock, or `none` if base has no perf"
  )
  parser.add_argument("--out", required=True, help="directory for head.json and base.json")
  parser.add_argument("--outcome", required=True, help="where a reason to stop is written")
  parser.add_argument("--iterations", type=int, default=10)
  parser.add_argument("--timeout", type=float, default=600.0, help="seconds, per callgrind run")
  parser.add_argument("--jobs", type=int, default=0, help="parallel runs; 0 is one per CPU")
  parser.add_argument("--data", choices=("yes", "no"), default="yes")
  parser.add_argument(
    "--families",
    default="",
    help="comma-separated workload families to count; empty counts all",
  )
  parser.add_argument("--threshold", type=float, help="the gate's line, in per cent")
  parser.add_argument("--j1-rows", default="", help="comma-separated workloads with J1's verdict")
  parser.add_argument("--j1-threshold", type=float, help="J1's allowance, in per cent")
  parser.add_argument(
    "--spread-share", type=float, help="the share of its finest line a reading may spread"
  )
  args = parser.parse_args()

  n = args.iterations
  if n < 8:
    parser.error(f"--iterations {n}: n must be at least 8")
  if args.timeout <= 0:
    parser.error("--timeout must be positive")
  j1_rows = [name for name in args.j1_rows.split(",") if name]
  if args.spread_share is not None and (
    args.threshold is None or (j1_rows and args.j1_threshold is None)
  ):
    parser.error("--spread-share needs --threshold, and --j1-threshold with --j1-rows")
  data = args.data == "yes"
  jobs = args.jobs if args.jobs > 0 else (os.cpu_count() or 1)
  width = len(str(3 * n * ESCALATION))

  if shutil.which("valgrind") is None:
    fail(args.outcome, "valgrind is not installed on this host")

  has_base = args.base != "none"
  head_resolved = os.path.realpath(args.head)
  print(f"icount: head wall_clock {head_resolved}")
  if has_base:
    base_resolved = os.path.realpath(args.base)
    print(f"icount: base wall_clock {base_resolved}")
    same = head_resolved == base_resolved
    if not same:
      try:
        same = os.path.samefile(args.head, args.base)
      except OSError:
        pass
    if same:
      fail(
        args.outcome,
        f"the head's and the base's wall_clock are one file, {head_resolved}: a count of it "
        f"against itself reads no difference",
      )
    lengths = [len(os.fsencode(path)) for path in (args.head, args.base)]
    if lengths[0] != lengths[1]:
      fail(
        args.outcome,
        f"the two sides' wall_clock are at paths of different lengths ({lengths[0]} and "
        f"{lengths[1]} bytes), so their stacks would be laid out apart",
      )
  else:
    print("icount: base wall_clock none (merge-base predates perf)")

  host = host_facts()
  print(
    f"icount: {host['image']}: {host['os']}, {host['arch']}, CPU {host['cpu']}, "
    f"{host['valgrind']}"
  )
  print(
    f"icount: each row and size at n = {n}, {2 * n} and {3 * n}, and at {n} again; "
    + ("Ir gated, Dr and Dw read beside it" if data else "instructions only")
    + f"; {jobs} runs at a time"
  )

  head_rows = list_rows(args.head, "head", args.outcome)
  base_rows = list_rows(args.base, "base", args.outcome) if has_base else {}

  only_base = sorted(set(base_rows) - set(head_rows))
  if only_base:
    fail(args.outcome, f"base lists rows absent from head: {only_base}")
  mismatched = [
    (name, base_rows[name], head_rows[name])
    for name in base_rows
    if base_rows[name] != head_rows[name]
  ]
  if mismatched:
    fail(args.outcome, f"base and head disagree on shared row definitions: {mismatched}")

  families = [name.strip() for name in args.families.split(",") if name.strip()]
  if families:
    known_families = {family for family, _, _ in head_rows.values()}
    unknown = [family for family in families if family not in known_families]
    if unknown:
      fail(args.outcome, f"--families names unknown family/families: {unknown}")
    wanted = set(families)
    head_rows = {name: info for name, info in head_rows.items() if info[0] in wanted}
    base_rows = {name: info for name, info in base_rows.items() if info[0] in wanted}
    if not head_rows:
      fail(args.outcome, f"--families {families} matched no workloads")
    print(f"icount: filtering to families {', '.join(families)} ({len(head_rows)} workloads)")

  os.makedirs(args.out, exist_ok=True)
  scratch = os.path.join(args.out, "runs")
  os.makedirs(scratch, exist_ok=True)

  side_rows = {"head": (args.head, head_rows)}
  if base_rows:
    side_rows["base"] = (args.base, base_rows)

  points = (n, 2 * n, 3 * n, n)
  tasks = [
    (side, binary, name, size, point, take)
    for side, (binary, rows) in side_rows.items()
    for name in rows
    for size in ("lo", "hi")
    for take, point in enumerate(points)
  ]
  results = run_all(tasks, scratch, args.timeout, data, width, jobs, "")

  workloads = {"head": {}, "base": {}}
  for side, (binary, rows) in side_rows.items():
    for name, (family, lo_size, hi_size) in rows.items():
      workloads[side][name] = read_row(
        results, side, binary, name,
        {"family": family, "lo_size": lo_size, "hi_size": hi_size}, points, data, "",
      )

  again = []
  if args.spread_share is not None:
    again = escalations(
      workloads,
      lambda name: spread_bound(
        name, args.threshold, j1_rows, args.j1_threshold, args.spread_share
      )[0],
    )
  if again:
    longer = ESCALATION * n
    print(
      f"icount: read again at n = {longer}, {2 * longer} and {3 * longer} for the "
      f"spread past their bound: {', '.join(again)}"
    )
    again_tasks = [
      (side, binary, name, size, point, take)
      for side, (binary, rows) in side_rows.items()
      for name in again
      if name in rows
      for size in ("lo", "hi")
      for take, point in enumerate((longer, 2 * longer, 3 * longer))
    ]
    results = run_all(again_tasks, scratch, args.timeout * ESCALATION, data, width, jobs, "again ")
    for side, (binary, rows) in side_rows.items():
      for name in again:
        if name not in rows:
          continue
        first = workloads[side][name]
        row = read_row(
          results, side, binary, name, dict(first), (longer, 2 * longer, 3 * longer), data,
          "again ",
        )
        row["first"] = {
          "n": n,
          "spread": max(first["lo_spread"], first["hi_spread"]),
          "lo_spread": first["lo_spread"],
          "hi_spread": first["hi_spread"],
          "lo_totals": first.get("lo_totals"),
          "hi_totals": first.get("hi_totals"),
        }
        workloads[side][name] = row
  shutil.rmtree(scratch, ignore_errors=True)

  for side in ("head", "base"):
    document = {
      "instrument": "icount",
      "unit": "Ir/iter",
      "iterations": n,
      "points": [n, 2 * n, 3 * n],
      "escalation": ESCALATION,
      "data": data,
      "host": host,
      "workloads": workloads[side],
    }
    with open(os.path.join(args.out, f"{side}.json"), "w", encoding="utf-8") as handle:
      json.dump(document, handle, indent=2)
      handle.write("\n")
  return 0


if __name__ == "__main__":
  sys.exit(main())
