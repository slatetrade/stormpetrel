#!/usr/bin/env python3
"""Run the `against` benchmark suite (both quinn-proto builds, s2n-quic-core,
and stormpetrel-proto), check run-to-run determinism (<0.1%), emit JSON +
Markdown tables, and enforce `against/limits.toml`.
"""

import argparse
import concurrent.futures
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
HOST_OPTIONS = ["--sim-hints=fallback-llsc"] if platform.machine() in ("aarch64", "arm64") else []
CODEC_BATCH = 64
DETERMINISM_PCT = 0.1  # < 0.1% across two consecutive runs


def run_cmd(cmd, **kwargs):
    done = subprocess.run(cmd, capture_output=True, text=True, **kwargs)
    if done.returncode != 0:
        raise RuntimeError(
            f"command failed ({done.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{done.stdout[-12000:]}\nstderr:\n{done.stderr[-12000:]}"
        )
    return done.stdout


def parse_callgrind_summary_ir(path):
    events = None
    summary = None
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("events:"):
                events = line.split(":", 1)[1].split()
            elif line.startswith("summary:"):
                summary = [int(x) for x in line.split(":", 1)[1].split()]
    if not events or not summary or "Ir" not in events:
        raise ValueError(f"missing events/summary Ir in {path}")
    return summary[events.index("Ir")]


def parse_per_end_ir(callgrind_out):
    """Extract inclusive Ir for client/server send/recv wrappers via callgrind_annotate."""
    out = run_cmd(["callgrind_annotate", "--inclusive=yes", "--threshold=100", callgrind_out])
    wanted = (
        "client_drive_step",
        "client_send_step",
        "client_recv_step",
        "server_drive_step",
        "server_send_step",
        "server_recv_step",
    )
    found = {k: 0 for k in wanted}
    # Matches top-level wrappers (`::client_send_step` or mangled `16client_send_step`)
    # and skips nested closure frames so inclusive Ir is never double-counted.
    line_re = re.compile(
        r"^\s*([0-9,]+)\s+\([^)]+\)\s+.*?(client_drive_step|client_send_step|client_recv_step|server_drive_step|server_send_step|server_recv_step)(?!::)"
    )
    for line in out.splitlines():
        if "closure" in line.lower():
            continue
        m = line_re.match(line)
        if m:
            ir = int(m.group(1).replace(",", ""))
            fn = m.group(2)
            found[fn] += ir
    return found


def callgrind_codec_ir(binary, engine, row, scratch):
    """Measures Ir/op via n=10, 20, 30 (and n=10 again for determinism)."""
    points = (10, 20, 30, 10)
    totals = []
    for idx, n in enumerate(points):
        out = os.path.join(scratch, f"cg-codec-{engine}-{row}-{n}-{idx}.out")
        try:
            cmd = [
                "valgrind",
                "--tool=callgrind",
                f"--callgrind-out-file={out}",
                "--cache-sim=no",
                "--branch-sim=no",
                "--collect-systime=no",
                *HOST_OPTIONS,
                binary,
                "--count",
                engine,
                row,
                "--iterations",
                str(n),
            ]
            run_cmd(cmd, timeout=180)
            totals.append(parse_callgrind_summary_ir(out))
        finally:
            if os.path.exists(out):
                os.remove(out)
    t10a, t20, t30, t10b = totals
    if t10a > 0:
        drift = abs(t10b - t10a) / t10a * 100.0
        if drift >= DETERMINISM_PCT:
            raise RuntimeError(
                f"non-deterministic codec count for {engine}/{row}: n=10 gave {t10a} vs {t10b} ({drift:.4f}%)"
            )
    ir_per_op = (t30 - t10a) / (20.0 * CODEC_BATCH)
    return ir_per_op


def callgrind_conn_ir(binary, engine, row, scratch, tag="r1"):
    """Measures total and per-end inclusive Ir for one connection workload."""
    out = os.path.join(scratch, f"cg-conn-{engine}-{row}-{tag}.out")
    try:
        cmd = [
            "valgrind",
            "--tool=callgrind",
            f"--callgrind-out-file={out}",
            "--cache-sim=no",
            "--branch-sim=no",
            "--collect-systime=no",
            *HOST_OPTIONS,
            binary,
            "--count",
            engine,
            row,
            "--iterations",
            "1",
        ]
        run_cmd(cmd, timeout=240)
        total_ir = parse_callgrind_summary_ir(out)
        per_end = parse_per_end_ir(out)
        return total_ir, per_end
    finally:
        if os.path.exists(out):
            os.remove(out)


def check_close(label, a, b):
    if a == b:
        return
    denom = max(abs(a), abs(b), 1.0)
    pct = abs(a - b) / denom * 100.0
    if pct >= DETERMINISM_PCT:
        raise RuntimeError(f"determinism check failed for {label}: {a} vs {b} ({pct:.4f}% >= {DETERMINISM_PCT}%)")


def render_markdown(data, elapsed_s):
    lines = []
    lines.append(f"### `against` benchmark report ({elapsed_s:.1f} s total)\n")
    lines.append("#### Codec rows (Ir/op, post-start allocations)\n")
    lines.append(
        "| row | stormpetrel Ir | s2n-quic-core Ir | quinn 0.11.19 Ir | quinn main Ir | ours / best quinn | stormpetrel allocs |"
    )
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for row, engines in data["codec"].items():
        sp = engines.get("stormpetrel", {})
        s2n = engines.get("s2n_quic_core", {})
        q11 = engines.get("quinn_0_11_19", {})
        qm = engines.get("quinn_main", {})
        sp_ir = sp.get("ir_per_op")
        q_irs = [x.get("ir_per_op") for x in (q11, qm) if x.get("ir_per_op") is not None]
        ratio = f"{sp_ir / min(q_irs):.4f}" if (sp_ir is not None and q_irs) else "-"
        fmt = lambda v: f"{v:,.1f}" if v is not None else "-"
        lines.append(
            f"| `{row}` | {fmt(sp_ir)} | {fmt(s2n.get('ir_per_op'))} | {fmt(q11.get('ir_per_op'))} "
            f"| {fmt(qm.get('ir_per_op'))} | {ratio} | {sp.get('client_allocs_post_hs', 0)} |"
        )

    lines.append(
        "\nThe ratio compares what a caller pays, and not the same steps everywhere. "
        "In `quic_long_header`, `quic_short_header` and `quic_coalesced_3`, quinn-proto makes and frees "
        "the buffer that it takes a datagram in, and does the first step of decoding alone; "
        "stormpetrel has no buffer, and in the first two it goes on to the packet number. "
        "In `quic_params_write`, quinn-proto writes parameters that it has read, so without the "
        "shuffled order and the reserved parameter of its own; stormpetrel writes both."
    )

    lines.append("\n#### Connection rows (`quinn-proto =0.11.19` and `quinn-proto main`)\n")
    lines.append(
        "| row | engine | c tx Ir/dg | c rx Ir/dg | s tx Ir/dg | s rx Ir/dg | "
        "c allocs (B) | s allocs (B) | c peak B | s peak B | datagrams (sent/lost) | sim ms | wall ms |"
    )
    lines.append(
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    )
    for row, engines in data["conn"].items():
        for eng in ("quinn_0_11_19", "quinn_main"):
            m = engines.get(eng)
            if not m:
                continue
            fmt_ir = lambda v: f"{v:,.0f}" if v is not None else "-"
            lines.append(
                f"| `{row}` | `{eng}` | {fmt_ir(m.get('client_tx_ir_per_dg'))} "
                f"| {fmt_ir(m.get('client_rx_ir_per_dg'))} | {fmt_ir(m.get('server_tx_ir_per_dg'))} "
                f"| {fmt_ir(m.get('server_rx_ir_per_dg'))} "
                f"| {m['client_allocs_post_hs']:,} ({m['client_bytes_post_hs']:,}) "
                f"| {m['server_allocs_post_hs']:,} ({m['server_bytes_post_hs']:,}) "
                f"| {m['client_peak_bytes']:,} | {m['server_peak_bytes']:,} "
                f"| {m['line_sent']:,} / {m['line_lost']:,} "
                f"| {m['sim_time_ns'] / 1e6:,.1f} | {m['wall_time_ns'] / 1e6:,.1f} |"
            )
    lines.append(
        "\nquinn-proto takes each datagram as a buffer of its own, so an allocation "
        "and a copy for each are part of its receiving rows; every user of it pays them."
    )
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--out-json", default=os.path.join(HERE, "target", "against-readings.json"))
    ap.add_argument("--out-md", default=os.path.join(HERE, "target", "against-report.md"))
    ap.add_argument("--skip-gate", action="store_true")
    args = ap.parse_args()

    started = time.monotonic()

    # 1. Prove the gate works before running workloads.
    print("against: running gate self-test...")
    print(run_cmd([sys.executable, os.path.join(HERE, "gate_selftest.py")]).strip())

    # 2. Build the harness in release mode (with debug symbols for callgrind_annotate).
    print("against: building harness...")
    run_cmd(["cargo", "build", "--manifest-path", os.path.join(HERE, "Cargo.toml"), "--release"])
    binary = os.path.join(HERE, "target", "release", "against")

    listed = run_cmd([binary, "--list"]).strip().splitlines()
    conn_items = []
    codec_items = []
    for line in listed:
        fam, eng, row = line.split()
        if fam == "conn":
            conn_items.append((eng, row))
        else:
            codec_items.append((eng, row))

    data = {"codec": {}, "conn": {}, "determinism_checked": []}

    # 3. Collect native metrics (allocations, bytes, peak memory, datagrams, sim time, wall time).
    print(f"against: measuring metrics for {len(codec_items)} codec and {len(conn_items)} connection entries...")
    for eng, row in codec_items:
        m = json.loads(run_cmd([binary, "--metrics", eng, row]))
        data["codec"].setdefault(row, {})[eng] = m
    for eng, row in conn_items:
        m = json.loads(run_cmd([binary, "--metrics", eng, row]))
        data["conn"].setdefault(row, {})[eng] = m

    # 4. Run Callgrind in parallel across all non-idle connection rows (heaviest first
    #    for lowest makespan on 4 vCPUs), codec rows, and determinism reruns.
    weight = {
        "bulk_rustls": 0,
        "datagrams": 1,
        "datagrams_batched": 2,
        "bulk_lossy": 3,
        "streams_1000": 4,
        "exchanges": 5,
        "bulk_reordered": 6,
        "bulk_small_writes": 7,
        "bulk": 8,
        "bulk_batched": 9,
        "handshake_rustls": 10,
        "handshake": 11,
    }
    conn_sorted = sorted(
        [(eng, row) for eng, row in conn_items if row != "idle_1000"],
        key=lambda pair: (weight.get(pair[1], 50), pair[0]),
    )
    det_pairs = [
        ("quinn_0_11_19", "handshake"),
        ("quinn_0_11_19", "bulk_lossy"),
        ("quinn_main", "bulk_reordered"),
        ("quinn_main", "bulk_batched"),
        ("quinn_main", "handshake_rustls"),
    ]
    with tempfile.TemporaryDirectory() as scratch:
        print(f"against: running callgrind ({args.jobs} workers)...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            conn_futs = {
                pool.submit(callgrind_conn_ir, binary, eng, row, scratch, "r1"): (eng, row)
                for eng, row in conn_sorted
            }
            det_futs = {
                pool.submit(callgrind_conn_ir, binary, eng, row, scratch, "r2"): (eng, row)
                for eng, row in det_pairs
            }
            codec_futs = {
                pool.submit(callgrind_codec_ir, binary, eng, row, scratch): (eng, row)
                for eng, row in codec_items
            }

            for fut in concurrent.futures.as_completed(codec_futs):
                eng, row = codec_futs[fut]
                ir = fut.result()
                data["codec"][row][eng]["ir_per_op"] = ir
                print(f"  codec {row:<18} {eng:<14} {ir:>8.1f} Ir/op")

            for fut in concurrent.futures.as_completed(conn_futs):
                eng, row = conn_futs[fut]
                total_ir, per_end = fut.result()
                m = data["conn"][row][eng]
                m["total_ir"] = total_ir
                m["client_tx_ir_per_dg"] = (
                    (per_end["client_drive_step"] + per_end["client_send_step"]) / m["client_tx_datagrams"]
                    if m["client_tx_datagrams"] > 0
                    else 0.0
                )
                m["client_rx_ir_per_dg"] = (
                    per_end["client_recv_step"] / m["client_rx_datagrams"]
                    if m["client_rx_datagrams"] > 0
                    else 0.0
                )
                m["server_tx_ir_per_dg"] = (
                    (per_end["server_drive_step"] + per_end["server_send_step"]) / m["server_tx_datagrams"]
                    if m["server_tx_datagrams"] > 0
                    else 0.0
                )
                m["server_rx_ir_per_dg"] = (
                    per_end["server_recv_step"] / m["server_rx_datagrams"]
                    if m["server_rx_datagrams"] > 0
                    else 0.0
                )
                print(
                    f"  conn  {row:<18} {eng:<14} total={total_ir:,} Ir  "
                    f"c_tx={m['client_tx_ir_per_dg']:,.0f} c_rx={m['client_rx_ir_per_dg']:,.0f} "
                    f"s_tx={m['server_tx_ir_per_dg']:,.0f} s_rx={m['server_rx_ir_per_dg']:,.0f}"
                )

            # 5. Determinism proof: verify < 0.1% delta on every counted metric and Ir.
            print("against: verifying run-to-run determinism (< 0.1%)...")
            for fut in concurrent.futures.as_completed(det_futs):
                eng, row = det_futs[fut]
                ir2, _ = fut.result()
                m1 = data["conn"][row][eng]
                m2 = json.loads(run_cmd([binary, "--metrics", eng, row]))
                for k in (
                    "client_tx_datagrams",
                    "client_rx_datagrams",
                    "server_tx_datagrams",
                    "server_rx_datagrams",
                    "client_allocs_post_hs",
                    "client_bytes_post_hs",
                    "client_peak_bytes",
                    "server_allocs_post_hs",
                    "server_bytes_post_hs",
                    "server_peak_bytes",
                    "sim_time_ns",
                ):
                    check_close(f"{eng}/{row}.{k}", float(m1[k]), float(m2[k]))
                check_close(f"{eng}/{row}.total_ir", float(m1["total_ir"]), float(ir2))
                data["determinism_checked"].append({"engine": eng, "row": row, "ir1": m1["total_ir"], "ir2": ir2})
            print("against: determinism check passed (< 0.1% on every counted metric).")

    elapsed_s = time.monotonic() - started
    os.makedirs(os.path.dirname(args.out_json), exist_ok=True)
    with open(args.out_json, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    md = render_markdown(data, elapsed_s)
    with open(args.out_md, "w", encoding="utf-8") as fh:
        fh.write(md)

    print()
    print(md)
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write(md)

    if not args.skip_gate:
        gate_cmd = [
            sys.executable,
            os.path.join(HERE, "gate.py"),
            "--limits",
            os.path.join(HERE, "limits.toml"),
            "--readings",
            args.out_json,
        ]
        done = subprocess.run(gate_cmd)
        if done.returncode != 0:
            sys.exit(done.returncode)


if __name__ == "__main__":
    main()
