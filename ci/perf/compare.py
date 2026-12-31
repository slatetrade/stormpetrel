#!/usr/bin/env python3
"""Compare two perf readings and decide whether the head side regressed.

Both readings come from the same CI run, the same runner and the same toolchain — see
`ci/perf/run.sh`.

Two things are gated, per workload:

  * **the absolute**, at each of the workload's two sizes;
  * **the ratio** `hi / lo`, which catches a change of complexity law.

Three instruments are read: `alloc`, peak bytes; `wall`, nanoseconds per iteration; and `icount`,
instructions per iteration as `ci/perf/icount.py` counts them.

A row present in `head` that `base` does not have is printed with its head readings and verdict
`not measured` (`not in base`), and is not a failure. A row present in `base` and missing from
`head` is refused. A row present in both sides that fails to measure on either side (`NOT MEASURED`)
fails the stage.
"""

import argparse
import json
import os
import re
import sys

ACCEPT_RE = re.compile(
  r"^\s*Perf-accept:\s*(?:(?P<scope>icount)/)?(?P<workload>[A-Za-z0-9_]+)\s*"
  r"\+?(?P<pct>[0-9]+(?:\.[0-9]+)?)\s*%\s*(?P<reason>\S.*?)\s*$"
)

UNITS = {"alloc": "bytes", "wall": "ns/iter", "icount": "Ir/iter"}

DATA_COLUMNS = (("Dr", ("dr",)), ("Dw", ("dw",)), ("Dr+Dw", ("dr", "dw")))

OUTCOME = None


def write_outcome(text):
  if OUTCOME:
    with open(OUTCOME, "w", encoding="utf-8") as handle:
      handle.write(text + "\n")


def refuse(message):
  """Stop without a verdict: the reason is the error, and the first line of it is the outcome."""
  write_outcome(f"NOT MEASURED: {message.splitlines()[0]}")
  sys.exit(f"::error::{message}")


def load_min(paths):
  """Read one side, reducing several invocations to the smallest reading of each row."""
  merged = None
  for path in paths:
    with open(path, encoding="utf-8") as handle:
      document = json.load(handle)
    if merged is None:
      merged = document
      continue
    if set(merged["workloads"]) != set(document["workloads"]):
      refuse(f"{path} measured a different workload set from the first file on its side")
    for name, row in document["workloads"].items():
      into = merged["workloads"][name]
      for field in ("lo", "hi"):
        into[field] = min(into[field], row[field])
  return merged


def parse_acceptances(path, kind):
  """Read `Perf-accept:` trailers, one per line, scoped to `kind`'s instrument."""
  scope = "icount" if kind == "icount" else None
  accepted = {}
  if not path or not os.path.exists(path):
    return accepted
  with open(path, encoding="utf-8") as handle:
    for lineno, line in enumerate(handle, 1):
      if not line.strip():
        continue
      match = ACCEPT_RE.match(line)
      if not match:
        refuse(
          f"{path}:{lineno}: cannot read this as an acceptance:\n"
          f"    {line.strip()}\n"
          "  expected: Perf-accept: [icount/]<workload> +<pct>% <why it is worth it>"
        )
      if match["scope"] != scope:
        continue
      name, pct, reason = match["workload"], float(match["pct"]), match["reason"]
      if name not in accepted or pct > accepted[name][0]:
        accepted[name] = (pct, reason)
  return accepted


def percent(base, head):
  if base == 0:
    return 0.0 if head == 0 else float("inf")
  return (head - base) / base * 100.0


def ratio(row):
  return row["hi"] / row["lo"] if row["lo"] else None


def data_delta(base, head, size, keys, bound):
  """The head's change in reads, writes or both at `size`, in per cent, or None if not read."""
  values = []
  for row in (base, head):
    parts = [row.get(f"{size}_{key}") for key in keys]
    if any(part is None for part in parts):
      return None
    if bound is not None and any(
      (row.get(f"{size}_{key}_spread") or 0.0) > bound for key in keys
    ):
      return None
    values.append(sum(parts))
  return percent(values[0], values[1])


def cell(value, spec):
  return "-" if value is None else format(value, spec)


def signed(value):
  return "-" if value is None else f"{value:+.3f}%"


def share(value):
  return "-" if value is None else f"{value:.3f}%"


def spread_bound(name, threshold, j1_rows, j1_threshold, spread_share):
  """`(bound, line)`: the spread a reading of `name` may carry, and the line that sets it."""
  line = min(threshold, j1_threshold) if name in j1_rows else threshold
  return line * spread_share, line


def count_heading(head, args, j1_rows):
  """The count table's heading: what it was read on, how, and what its threshold rests on."""
  host = head.get("host", {})
  n = head["iterations"]
  collected = (
    "Ir is gated, and reads and writes are shown below it with no verdict."
    if head.get("data")
    else "**Instructions only**: reads and writes were not collected."
  )
  lines = [
    f"### instruction counts, {host.get('image', 'unknown image')}",
    "",
    f"{host.get('os', '?')}, {host.get('arch', '?')}, CPU {host.get('cpu', '?')}, "
    f"{host.get('valgrind', '?')}. Every workload and size was read at n = {n}, {2 * n} and "
    f"{3 * n} iterations, and at {n} again, and each reading is the cost over "
    f"iterations {n + 1} to {3 * n}. {collected}",
    "",
  ]
  if args.spread_share is not None:
    finest = [args.threshold * args.spread_share]
    if j1_rows:
      finest.append(min(args.threshold, args.j1_threshold) * args.spread_share)
    longer = head.get("escalation")
    again = (
      f" A workload past that on either side, at either size, is read again at "
      f"n = {longer * n}, {2 * longer * n} and {3 * longer * n}, and that reading is used; the "
      "column `n` says which a workload was read at."
      if longer
      else ""
    )
    lines.append(
      "A reading's **spread** is how far apart the two halves of those iterations read. It may be "
      f"at most {args.spread_share:.0%} of the finest line its workload is read against: "
      + f"{finest[0]:g}% for the +{args.threshold:g}% line"
      + (f", {finest[1]:g}% for J1's rows" if j1_rows else "")
      + f".{again} A reading past it still is NOT MEASURED."
    )
    lines.append("")
  drift = (
    f"**No drift sample exists for these rows on this image.** The +{args.threshold:g}% line is "
    "the initial standing gate; a row absent from the base reports `not measured` without failing."
  )
  if host.get("arch") in ("x86_64", "amd64", "AMD64"):
    lines.append(
      drift + " Under valgrind every row runs its AVX2 and SSE paths: valgrind offers no AVX-512, "
      "which wall-clock runs may take."
    )
  else:
    lines.append(drift)
  if j1_rows:
    named = ", ".join(f"`{name}`" for name in j1_rows)
    lines.append("")
    lines.append(
      f"J1's +{args.j1_threshold:g}% is a second verdict on {named}: shown in the table and "
      "raised as a warning, never as `ok`, and it fails nothing."
    )
  return "\n".join(lines) + "\n\n"


def main():
  global OUTCOME
  parser = argparse.ArgumentParser()
  parser.add_argument("--kind", choices=sorted(UNITS), required=True)
  parser.add_argument("--base", required=True, help="comma-separated JSON readings")
  parser.add_argument("--head", required=True, help="comma-separated JSON readings")
  parser.add_argument("--threshold", type=float, required=True)
  parser.add_argument("--ratio-tolerance", type=float, required=True)
  parser.add_argument("--accept-file")
  parser.add_argument("--summary", help="append a markdown table here (GITHUB_STEP_SUMMARY)")
  parser.add_argument("--outcome", help="write this stage's part of the run's last line here")
  parser.add_argument("--j1-rows", default="", help="comma-separated workloads with J1's verdict")
  parser.add_argument("--j1-threshold", type=float, help="J1's allowance, in per cent")
  parser.add_argument(
    "--spread-share", type=float, help="the share of its finest line a reading may spread"
  )
  args = parser.parse_args()
  OUTCOME = args.outcome
  counting = args.kind == "icount"
  j1_rows = [name for name in args.j1_rows.split(",") if name]
  if j1_rows and args.j1_threshold is None:
    parser.error("--j1-rows needs --j1-threshold")
  if args.spread_share is not None and not (counting and 0 < args.spread_share <= 1):
    parser.error("--spread-share is a fraction in (0, 1], and a count's alone")
  data_bound = args.threshold * args.spread_share if args.spread_share is not None else None

  if counting and ("," in args.base or "," in args.head):
    refuse("a count is read once on each side, and there is nothing to reduce")
  base = load_min(args.base.split(","))
  head = load_min(args.head.split(","))
  unit = UNITS[args.kind]

  if base["instrument"] != head["instrument"]:
    refuse(
      f"the two sides were produced by different instruments "
      f"({base['instrument']} vs {head['instrument']})"
    )
  if counting:
    for field in ("iterations", "points"):
      if base.get(field) != head.get(field):
        refuse(
          f"the two sides were read at different {field} ({base.get(field)} vs "
          f"{head.get(field)}), so their counts are not one difference apart"
        )

  only_base = sorted(set(base["workloads"]) - set(head["workloads"]))
  only_head = sorted(set(head["workloads"]) - set(base["workloads"]))
  if only_base or (not counting and only_head):
    refuse(
      "the two sides measured different workloads — the instrument is not the same on "
      f"both.\n  only in base: {only_base}\n  only in head: {only_head}"
    )
  if not head["workloads"]:
    refuse("the head side measured no workloads")

  for name in head["workloads"]:
    if name not in base["workloads"]:
      continue
    for field in ("lo_size", "hi_size"):
      if base["workloads"][name][field] != head["workloads"][name][field]:
        refuse(
          f"`{name}` was read at different {field} on the two sides "
          f"({base['workloads'][name][field]} vs {head['workloads'][name][field]}) — the ratio "
          "is not a comparison"
        )
  missing = [name for name in j1_rows if name not in head["workloads"]]
  if missing:
    refuse(f"--j1-rows names {missing}, which the readings do not hold")
  data = counting and bool(base.get("data")) and bool(head.get("data"))

  accepted = parse_acceptances(args.accept_file, args.kind)

  rows = []
  for name, h in head["workloads"].items():
    b = base["workloads"].get(name)
    if b is None:
      # Row present in head only (absent in base): report head counts and `not measured`,
      # without failing, unless head itself failed to measure the row.
      unmeasured = h.get("not_measured") or ""
      if not unmeasured and None in (h["lo"], h["hi"]):
        unmeasured = "head side's readings hold no number for it"
      spreads = [
        ("head", size, h[f"{size}_spread"])
        for size in ("lo", "hi")
        if h.get(f"{size}_spread") is not None
      ]
      spread = max((value for _, _, value in spreads), default=None)
      row_n = h.get("n", head.get("iterations"))
      if not unmeasured and args.spread_share is not None:
        bound, line = spread_bound(name, args.threshold, j1_rows, args.j1_threshold, args.spread_share)
        first = h.get("first")
        before = f", after {first['spread']:.3f}% at n={first['n']}" if first else ""
        unmeasured = "; ".join(
          f"{side} side, {size}: its halves read {value:.3f}% apart at n={row_n}{before}, past the "
          f"{bound:g}% a reading against the +{line:g}% line may spread"
          for side, size, value in spreads
          if value > bound
        )
      if unmeasured:
        rows.append(
          {
            "name": name, "family": h["family"], "measured": False, "missing_base": False,
            "base_lo": None, "head_lo": None, "lo_pct": None,
            "base_hi": None, "head_hi": None, "hi_pct": None,
            "worst": None, "base_ratio": None, "head_ratio": None, "ratio_delta": None,
            "verdict": "NOT MEASURED", "reason": unmeasured, "j1": False, "data": {},
            "spread": spread, "n": row_n,
          }
        )
      else:
        rows.append(
          {
            "name": name, "family": h["family"], "measured": True, "missing_base": True,
            "base_lo": None, "head_lo": h["lo"], "lo_pct": None,
            "base_hi": None, "head_hi": h["hi"], "hi_pct": None,
            "worst": -1e9, "base_ratio": None, "head_ratio": ratio(h), "ratio_delta": None,
            "verdict": "not measured", "reason": "not in base", "j1": False, "data": {},
            "spread": spread, "n": row_n,
          }
        )
      continue

    unmeasured = "; ".join(why for why in (b.get("not_measured"), h.get("not_measured")) if why)
    if not unmeasured and None in (b["lo"], b["hi"], h["lo"], h["hi"]):
      unmeasured = "a side's readings hold no number for it"
    spreads = [
      (side, size, row[f"{size}_spread"])
      for side, row in (("base", b), ("head", h))
      for size in ("lo", "hi")
      if row.get(f"{size}_spread") is not None
    ]
    spread = max((value for _, _, value in spreads), default=None)
    row_n = h.get("n", head.get("iterations"))
    if not unmeasured and counting and b.get("n") != h.get("n"):
      unmeasured = f"the two sides read it at different n ({b.get('n')} and {h.get('n')})"
    if not unmeasured and args.spread_share is not None:
      bound, line = spread_bound(name, args.threshold, j1_rows, args.j1_threshold, args.spread_share)
      first = h.get("first")
      before = f", after {first['spread']:.3f}% at n={first['n']}" if first else ""
      unmeasured = "; ".join(
        f"{side} side, {size}: its halves read {value:.3f}% apart at n={row_n}{before}, past the "
        f"{bound:g}% a reading against the +{line:g}% line may spread"
        for side, size, value in spreads
        if value > bound
      )
    if unmeasured:
      rows.append(
        {
          "name": name, "family": h["family"], "measured": False, "missing_base": False,
          "base_lo": None, "head_lo": None, "lo_pct": None,
          "base_hi": None, "head_hi": None, "hi_pct": None,
          "worst": None, "base_ratio": None, "head_ratio": None, "ratio_delta": None,
          "verdict": "NOT MEASURED", "reason": unmeasured, "j1": False, "data": {},
          "spread": spread, "n": row_n,
        }
      )
      continue
    lo_pct, hi_pct = percent(b["lo"], h["lo"]), percent(b["hi"], h["hi"])
    worst = max(lo_pct, hi_pct)
    base_ratio, head_ratio = ratio(b), ratio(h)
    ratio_delta = (
      head_ratio - base_ratio if base_ratio is not None and head_ratio is not None else None
    )

    ceiling, reason = accepted.get(name, (None, None))
    over_abs = worst > args.threshold
    over_ratio = ratio_delta is not None and ratio_delta > args.ratio_tolerance

    if not over_abs and not over_ratio:
      verdict = "ok"
    elif ceiling is not None and worst <= ceiling and not over_ratio:
      verdict = f"accepted (<= +{ceiling:g}%)"
    elif over_ratio:
      verdict = "LAW CHANGED"
    else:
      verdict = "REGRESSION"

    j1 = (
      name in j1_rows and verdict not in ("REGRESSION", "LAW CHANGED")
      and worst > args.j1_threshold
    )
    if j1:
      over = f"over J1 (+{args.j1_threshold:g}%)"
      verdict = over if verdict == "ok" else f"{verdict}; {over}"

    rows.append(
      {
        "name": name,
        "family": h["family"],
        "measured": True,
        "missing_base": False,
        "base_lo": b["lo"], "head_lo": h["lo"], "lo_pct": lo_pct,
        "base_hi": b["hi"], "head_hi": h["hi"], "hi_pct": hi_pct,
        "worst": worst,
        "base_ratio": base_ratio, "head_ratio": head_ratio, "ratio_delta": ratio_delta,
        "verdict": verdict, "reason": reason, "j1": j1,
        "data": {
          (label, size): data_delta(b, h, size, keys, data_bound)
          for label, keys in DATA_COLUMNS
          for size in ("lo", "hi")
        } if data else {},
        "spread": spread, "n": row_n,
      }
    )

  rows.sort(
    key=lambda row: (row["measured"], row["missing_base"], -row["worst"] if row["measured"] else 0.0)
  )

  width = max(len(row["name"]) for row in rows)
  spread_title = f"  {'n':>4}  {'spread':>8}" if counting else ""
  print()
  print(
    f"{'workload':<{width}}  {'lo delta':>9}  {'hi delta':>9}  "
    f"{'base hi/lo':>10}  {'head hi/lo':>10}{spread_title}  verdict"
  )
  print("-" * (width + 60 + len(spread_title)))
  for row in rows:
    spread_cell = f"  {cell(row['n'], 'd'):>4}  {share(row['spread']):>8}" if counting else ""
    print(
      f"{row['name']:<{width}}  {signed(row['lo_pct']):>9}  {signed(row['hi_pct']):>9}  "
      f"{cell(row['base_ratio'], '.3f'):>10}  {cell(row['head_ratio'], '.3f'):>10}{spread_cell}  "
      f"{row['verdict']}"
    )
    if row["reason"] and (
      row["verdict"].startswith("accepted") or not row["measured"] or row["missing_base"]
    ):
      print(f"{'':<{width}}  reason: {row['reason']}")
  print()
  print(
    f"unit {unit}; a workload fails above +{args.threshold:g}% at either size, or on a per-doubling "
    f"ratio more than {args.ratio_tolerance:g} above the base's. Both sides were built and measured "
    "in this run, on this runner, with this toolchain."
  )
  columns = [(label, size) for label, _ in DATA_COLUMNS for size in ("lo", "hi")]
  if data and any(row["data"] for row in rows):
    wide = max(width, len("reads and writes"))
    print()
    print(
      f"{'reads and writes':<{wide}}  "
      + "  ".join(f"{label + ' ' + size:>10}" for label, size in columns)
      + "  (advisory, no verdict)"
    )
    for row in rows:
      values = [row["data"].get(column) for column in columns]
      print(f"{row['name']:<{wide}}  " + "  ".join(f"{signed(value):>10}" for value in values))

  failed = [row for row in rows if row["verdict"] in ("REGRESSION", "LAW CHANGED")]
  unmeasured = [row for row in rows if not row["measured"]]
  missing_base = [row for row in rows if row["missing_base"]]
  over_j1 = [row for row in rows if row["j1"]]

  for row in rows:
    if row["verdict"] == "LAW CHANGED":
      print(
        f"\nnote: `{row['name']}` changed its per-doubling ratio from {row['base_ratio']:.3f} to "
        f"{row['head_ratio']:.3f}. ~2 is linear and ~4 is quadratic, so this is a complexity "
        "change and not a constant-factor one."
      )

  if args.summary:
    with open(args.summary, "a", encoding="utf-8") as handle:
      if counting:
        handle.write(count_heading(head, args, j1_rows))
      else:
        handle.write(f"### {head['instrument']} vs merge-base\n\n")
      handle.write(
        f"| workload | family | base lo | head lo | base hi | head hi | "
        f"lo delta | hi delta | base hi/lo | head hi/lo |{' n | spread |' if counting else ''} verdict |\n"
      )
      handle.write(
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
        + (" ---: | ---: |" if counting else "") + " --- |\n"
      )
      for row in rows:
        note = ""
        if row["reason"] and (
          row["verdict"].startswith("accepted") or not row["measured"] or row["missing_base"]
        ):
          note = f" — {row['reason']}"
        spread_cell = f"{cell(row['n'], 'd')} | {share(row['spread'])} | " if counting else ""
        handle.write(
          f"| `{row['name']}` | {row['family']} | {cell(row['base_lo'], ',.0f')} | "
          f"{cell(row['head_lo'], ',.0f')} | {cell(row['base_hi'], ',.0f')} | "
          f"{cell(row['head_hi'], ',.0f')} | {signed(row['lo_pct'])} | {signed(row['hi_pct'])} | "
          f"{cell(row['base_ratio'], '.3f')} | {cell(row['head_ratio'], '.3f')} | "
          f"{spread_cell}{row['verdict']}{note} |\n"
        )
      handle.write(
        f"\nUnit **{unit}**. Threshold **+{args.threshold:g}%** at either size, ratio tolerance "
        f"**{args.ratio_tolerance:g}**; both sides built and measured in this run on this runner.\n\n"
      )
      if data and any(row["data"] for row in rows):
        handle.write(
          "#### Reads and writes, advisory\n\nPer iteration, head against base: Dr is data "
          "reads, Dw data writes. No verdict and no threshold reads this table.\n\n"
        )
        handle.write(
          "| workload | " + " | ".join(f"{label} {size}" for label, size in columns) + " |\n"
        )
        handle.write("| --- |" + " ---: |" * len(columns) + "\n")
        for row in rows:
          values = [signed(row["data"].get(column)) for column in columns]
          handle.write(f"| `{row['name']}` | " + " | ".join(values) + " |\n")
        handle.write("\n")

  for row in over_j1:
    print(
      f"::warning::{row['name']} ({args.kind}): {row['lo_pct']:+.3f}% at n={row_size(head, row, 'lo')} "
      f"and {row['hi_pct']:+.3f}% at n={row_size(head, row, 'hi')} {unit}, over J1's "
      f"+{args.j1_threshold:g}%. The +{args.threshold:g}% line passes it and J1 does not, so it "
      "is not called ok."
    )

  if not failed and not unmeasured:
    if missing_base and len(missing_base) == len(rows):
      outcome = f"all {len(rows)} row(s) not in base (not measured)"
    elif missing_base:
      outcome = (
        f"no workload over its threshold; {len(missing_base)} new row(s) not in base "
        "(not measured)"
      )
    else:
      outcome = "no workload over its threshold"
  else:
    pieces = []
    if failed:
      named = ", ".join(f"{row['name']} ({row['verdict']})" for row in failed)
      pieces.append(f"{len(failed)} over the threshold: {named}")
    if unmeasured:
      named = ", ".join(f"{row['name']} ({clip(row['reason'])})" for row in unmeasured)
      pieces.append(f"{len(unmeasured)} of {len(rows)} NOT MEASURED: {named}")
    if missing_base:
      pieces.append(f"{len(missing_base)} new row(s) not in base (not measured)")
    outcome = "; ".join(pieces)
    if len(unmeasured) == len(rows):
      outcome = f"NOT MEASURED: no workload could be read; {outcome}"
  if over_j1:
    outcome += f"; over J1's +{args.j1_threshold:g}%, a warning: " + ", ".join(
      row["name"] for row in over_j1
    )
  write_outcome(outcome)

  if not failed and not unmeasured:
    print(f"perf: no workload regressed ({args.kind}).")
    return 0

  print()
  for row in unmeasured:
    print(f"::error::{row['name']} ({args.kind}): NOT MEASURED, so not compared: {row['reason']}")
  for row in failed:
    if row["base_ratio"] is None or row["head_ratio"] is None:
      shape = "ratio unavailable (the small size read zero)"
    else:
      shape = f"ratio {row['base_ratio']:.3f} -> {row['head_ratio']:.3f}"
    print(
      f"::error::{row['name']} ({args.kind}): {row['base_lo']:,.0f} -> {row['head_lo']:,.0f} at "
      f"n={row_size(head, row, 'lo')} ({row['lo_pct']:+.3f}%), "
      f"{row['base_hi']:,.0f} -> {row['head_hi']:,.0f} at "
      f"n={row_size(head, row, 'hi')} ({row['hi_pct']:+.3f}%) {unit}; {shape}."
    )

  print(
    "\nTo see it locally:\n"
    + ("    PERF_ONLY=icount ci/perf/run.sh <the merge-base sha>    # Linux, with valgrind\n"
       if counting else "    ci/perf/run.sh <the merge-base sha>\n")
  )
  constant_only = [row for row in failed if row["verdict"] == "REGRESSION"]
  if constant_only:
    print(
      "If the extra cost buys something worth having, record the trade in a commit message on this "
      "branch — one trailer per workload:\n"
    )
    scope = "icount/" if counting else ""
    for row in constant_only:
      ceiling = max(1.0, round(row["worst"] + 1.0))
      print(f"    Perf-accept: {scope}{row['name']} +{ceiling:g}% <why the extra cost is worth it>")
  return 1


def row_size(document, row, size):
  return document["workloads"][row["name"]][f"{size}_size"]


def clip(text, limit=120):
  return text if len(text) <= limit else text[: limit - 1] + "…"


if __name__ == "__main__":
  sys.exit(main())
