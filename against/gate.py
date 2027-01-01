#!/usr/bin/env python3
"""Enforce `against/limits.toml`, zero post-start allocations, and memory bounds."""

import argparse
import json
import sys
import tomllib

REGRESSION_TOLERANCE = 0.01  # +1%
RATCHET_THRESHOLD = 0.02     # -2%


def check(limits_data, readings_data):
    ratios = limits_data.get("ratios", {})
    codec = readings_data.get("codec", {})
    conn = readings_data.get("conn", {})

    failures = []
    ratchets = []
    summary = []

    # 1. Zero post-start allocations and memory bounds for every stormpetrel row.
    for family_name, table in (("codec", codec), ("conn", conn)):
        for row_name, engines in sorted(table.items()):
            ours = engines.get("stormpetrel")
            if not ours:
                continue
            allocs = ours.get("client_allocs_post_hs", 0) + ours.get("server_allocs_post_hs", 0)
            if allocs > 0:
                failures.append(
                    f"ALLOC FAIL [{family_name}/{row_name}]: stormpetrel performed {allocs} "
                    f"allocation(s) after start (0 allowed)"
                )
            max_mem = ours.get("max_memory_bytes")
            peak_mem = max(ours.get("client_peak_bytes", 0), ours.get("server_peak_bytes", 0))
            if max_mem is not None and peak_mem > max_mem:
                failures.append(
                    f"MEMORY FAIL [{family_name}/{row_name}]: stormpetrel peak {peak_mem} B "
                    f"exceeds Limits::max_memory {max_mem} B"
                )

    # 2. Instruction ratio gate against the better of the two quinn-proto builds.
    for row_name, limit in sorted(ratios.items()):
        engines = codec.get(row_name) or conn.get(row_name)
        if not engines or "stormpetrel" not in engines:
            failures.append(f"MISSING ROW: `{row_name}` listed in limits.toml has no stormpetrel reading")
            continue
        ours_ir = engines["stormpetrel"].get("ir_per_op")
        quinn_irs = [
            engines[k].get("ir_per_op")
            for k in ("quinn_0_11_19", "quinn_main")
            if k in engines and engines[k].get("ir_per_op") is not None
        ]
        if ours_ir is None or not quinn_irs:
            failures.append(
                f"MISSING READING: `{row_name}` missing stormpetrel or quinn Ir reading"
            )
            continue
        best_quinn = min(quinn_irs)
        if best_quinn <= 0:
            failures.append(f"INVALID READING: `{row_name}` best_quinn Ir <= 0")
            continue
        ratio = ours_ir / best_quinn
        delta_pct = (ratio - limit) / limit * 100.0
        if ratio > limit * (1.0 + REGRESSION_TOLERANCE):
            failures.append(
                f"REGRESSION [{row_name}]: ratio {ratio:.4f} (ours {ours_ir:.1f} / best_quinn "
                f"{best_quinn:.1f}) is +{delta_pct:.2f}% above limit {limit:.4f} (max +1.00%)"
            )
            summary.append((row_name, ours_ir, best_quinn, ratio, limit, "FAIL (regression)"))
        elif ratio < limit * (1.0 - RATCHET_THRESHOLD):
            new_line = f"{row_name} = {ratio:.4f}"
            ratchets.append(
                f"RATCHET [{row_name}]: ratio {ratio:.4f} is {delta_pct:.2f}% below limit "
                f"{limit:.4f} (>2% gain); update against/limits.toml to:\n  {new_line}"
            )
            summary.append((row_name, ours_ir, best_quinn, ratio, limit, "RATCHET (tighten)"))
        else:
            summary.append((row_name, ours_ir, best_quinn, ratio, limit, "ok"))

    return failures, ratchets, summary


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limits", required=True)
    ap.add_argument("--readings", required=True)
    args = ap.parse_args()

    with open(args.limits, "rb") as fh:
        limits_data = tomllib.load(fh)
    with open(args.readings, "r", encoding="utf-8") as fh:
        readings_data = json.load(fh)

    failures, ratchets, summary = check(limits_data, readings_data)

    print("row                   ours Ir    best quinn Ir    ratio    limit  verdict")
    print("-" * 76)
    for row_name, ours_ir, best_q, ratio, limit, verdict in summary:
        print(
            f"{row_name:<20} {ours_ir:>8.1f}  {best_q:>15.1f}  {ratio:>7.4f}  {limit:>7.4f}  {verdict}"
        )
    print()

    for msg in failures:
        print(f"ERROR: {msg}", file=sys.stderr)
    for msg in ratchets:
        print(f"ACTION REQUIRED: {msg}", file=sys.stderr)

    if failures:
        sys.exit(1)
    if ratchets:
        sys.exit(2)
    print("against-gate: all ratio, zero-allocation, and memory checks passed.")


if __name__ == "__main__":
    main()
