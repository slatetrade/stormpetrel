#!/usr/bin/env python3
"""Measure whole-handshake cost (client and server separately) for
`stormpetrel-proto` beside `quinn-proto =0.11.19` and `quinn-proto main`
using the shared `TlsFixture` (`rustls` + `ring`).

Collects:
1. Callgrind instruction counts (`Ir`) with `rustls` + cryptography counted
   apart via callgraph boundary accounting, plus function attribution.
2. Handshake and post-confirmation allocations (count and bytes).
3. Confirmed-at-rest octets per connection (across 100 live connections).
4. Wire datagrams and octets (at confirmation and after settlement).

Verifies < 0.1% run-to-run determinism across consecutive runs.
"""

import argparse
from collections import defaultdict, deque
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
DETERMINISM_PCT = 0.1  # < 0.1% across two consecutive runs

METRIC_ENGINES = (
    "stormpetrel",
    "stormpetrel_reserved",
    "quinn_0_11_19",
    "quinn_main",
)

COUNT_ENGINES = (
    "stormpetrel",
    "stormpetrel_reserved",
    "quinn_0_11_19",
    "quinn_main",
)

DETERMINISM_COUNT_ENGINES = (
    "stormpetrel",
    "quinn_0_11_19",
    "quinn_main",
)

HASH_SUFFIX_RE = re.compile(r"::h[0-9a-f]{16}$")
TLS_CRYPTO_FN_RE = re.compile(
    r"(?:^|[^a-zA-Z0-9_:])(?:rustls|ring|webpki|rustls_webpki|rustls_pki_types|untrusted|subtle|zeroize)::"
)
QUIC_CRATE_RE = re.compile(
    r"(?:^|[^a-zA-Z0-9_:])(?:stormpetrel_proto|quinn_proto|quinn_v011|quinn_main|against)::"
)


def run_cmd(cmd, **kwargs):
    done = subprocess.run(cmd, capture_output=True, text=True, **kwargs)
    if done.returncode != 0:
        raise RuntimeError(
            f"command failed ({done.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{done.stdout[-12000:]}\nstderr:\n{done.stderr[-12000:]}"
        )
    return done.stdout


def strip_hash(name):
    return HASH_SUFFIX_RE.sub("", name)


def resolve_compressed(raw, table):
    raw = raw.strip()
    if raw.startswith("("):
        close = raw.find(")")
        if close != -1:
            cid = raw[1:close]
            rest = raw[close + 1 :].strip()
            if rest:
                table[cid] = rest
                return rest
            return table.get(cid, raw)
    return raw


def parse_callgrind(path):
    """Parse a callgrind.out file into exact self_ir, call edges, and function files."""
    events = None
    positions = ["line"]
    summary_ir = None

    ob_map = {}
    fl_map = {}
    fn_map = {}

    cur_file = ""
    cur_fn = ""
    callee_file = ""
    callee_fn = ""
    pending_calls = None

    self_ir = defaultdict(int)
    fn_file = {}
    edges = defaultdict(lambda: [0, 0])  # (caller, callee) -> [calls, incl_ir]

    ir_idx = 0
    n_pos = 1

    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            if line.startswith("events:"):
                events = line.split(":", 1)[1].split()
                if "Ir" not in events:
                    raise ValueError(f"missing Ir event in {path}: {events}")
                ir_idx = events.index("Ir")
                continue
            if line.startswith("positions:"):
                positions = line.split(":", 1)[1].split()
                n_pos = len(positions)
                continue
            if line.startswith("summary:"):
                vals = [int(x) for x in line.split(":", 1)[1].split()]
                summary_ir = vals[ir_idx]
                continue
            if line.startswith(("version:", "creator:", "pid:", "cmd:", "part:", "desc:", "totals:")):
                continue

            if line.startswith("ob="):
                resolve_compressed(line[3:], ob_map)
                continue
            if line.startswith("fl="):
                cur_file = resolve_compressed(line[3:], fl_map)
                continue
            if line.startswith(("fi=", "fe=")):
                resolve_compressed(line[3:], fl_map)
                continue
            if line.startswith("fn="):
                cur_fn = resolve_compressed(line[3:], fn_map)
                if cur_fn not in fn_file and cur_file and cur_file != "???":
                    fn_file[cur_fn] = cur_file
                continue
            if line.startswith("cob="):
                resolve_compressed(line[4:], ob_map)
                continue
            if line.startswith("cfi="):
                callee_file = resolve_compressed(line[4:], fl_map)
                continue
            if line.startswith("cfn="):
                callee_fn = resolve_compressed(line[4:], fn_map)
                if callee_fn not in fn_file and callee_file and callee_file != "???":
                    fn_file[callee_fn] = callee_file
                continue
            if line.startswith("calls="):
                rest = line[6:].split()
                pending_calls = int(rest[0]) if rest else 1
                continue
            if line.startswith(("jump=", "jcnd=")):
                continue

            # Cost line: <pos_1> ... <pos_n> <ev_0> [<ev_1> ...]
            first = line[0]
            if first.isdigit() or first in ("+", "-", "*"):
                parts = line.split()
                if len(parts) <= n_pos + ir_idx:
                    pending_calls = None
                    continue
                ir = int(parts[n_pos + ir_idx])
                if pending_calls is not None:
                    rec = edges[(cur_fn, callee_fn)]
                    rec[0] += pending_calls
                    rec[1] += ir
                    pending_calls = None
                else:
                    self_ir[cur_fn] += ir

    if summary_ir is None:
        raise ValueError(f"missing summary Ir in {path}")

    total_self = sum(self_ir.values())
    if total_self != summary_ir:
        raise RuntimeError(
            f"callgrind self_ir sum mismatch in {path}: sum={total_self} vs summary={summary_ir}"
        )

    return summary_ir, dict(self_ir), dict(edges), fn_file


def classify_function(fn_name, file_path):
    """Classify a function into 'quic', 'tls_crypto', or 'other'.

    - `against::tls_fixture` (`SeededRandom`, `FixedClock`) is `tls_crypto`.
    - `stormpetrel_proto`, `quinn_proto`, `quinn_v011`, `quinn_main`, and the
      rest of `against` (`our_crypto`, `handshake_cost`, `quinn_hs_bench`) are
      `quic`, so our own adapter and TLS-pump overhead stays in QUIC (never
      hidden inside `tls_crypto`).
    - `rustls`, `ring` (including `ring_core_*` C/asm), `webpki`,
      `rustls-pki-types`, `untrusted`, `subtle`, `zeroize` are `tls_crypto`.
    - `core`/`alloc`/`std`/`libc` and utility crates are `other`.
    """
    fp = file_path or ""
    clean = strip_hash(fn_name)

    if "/tls_fixture.rs" in fp or "tls_fixture::" in clean:
        return "tls_crypto"

    # Drop glue for rustls/ring types belongs to tls_crypto; other drop glue stays other/quic.
    if clean.startswith("core::ptr::drop_in_place<"):
        if TLS_CRYPTO_FN_RE.search(clean) or "ring_core_" in clean:
            return "tls_crypto"
        return "other"

    if (
        "/stormpetrel-proto/src/" in fp
        or "/quinn-proto" in fp
        or "/against/harness/src/" in fp
    ):
        return "quic"

    if QUIC_CRATE_RE.search(clean) and not clean.startswith(("core::", "alloc::", "std::")):
        return "quic"

    if any(
        tok in fp
        for tok in (
            "/rustls-",
            "/rustls/",
            "/ring-",
            "/ring/",
            "/rustls-webpki-",
            "/webpki-",
            "/rustls-pki-types-",
            "/untrusted-",
            "/subtle-",
            "/zeroize-",
        )
    ):
        return "tls_crypto"

    if TLS_CRYPTO_FN_RE.search(clean) or "ring_core_" in clean:
        return "tls_crypto"

    return "other"


def sub_bucket_quic(fn_name, file_path):
    """Sub-classify a `quic_side` function for attribution reporting."""
    fp = file_path or ""
    clean = strip_hash(fn_name)
    if "/stormpetrel-proto/src/" in fp or "stormpetrel_proto::" in clean:
        return "stormpetrel_proto"
    if "/quinn-proto" in fp or "quinn_proto::" in clean or "quinn_v011::" in clean or "quinn_main::" in clean:
        return "quinn_proto"
    if "/against/harness/src/our_crypto.rs" in fp or "our_crypto::" in clean:
        return "harness_crypto_adapter"
    if "/against/harness/src/" in fp or "against::" in clean:
        return "harness_driver"
    return "std_or_dep"


def analyze_callgrind(path, iterations):
    """Split total Ir into QUIC vs TLS/crypto via exact callgraph boundary accounting."""
    summary_ir, self_ir, edges, fn_file = parse_callgrind(path)
    if summary_ir < 1_000_000:
        raise RuntimeError(
            f"callgrind collected suspiciously few instructions ({summary_ir:,}) in {path}; "
            "toggle-collect pattern may have missed"
        )

    nodes = set(self_ir.keys())
    adj = defaultdict(list)
    rev_adj = defaultdict(list)
    for (u, v), (calls, ir) in edges.items():
        nodes.add(u)
        nodes.add(v)
        adj[u].append((v, calls, ir))
        rev_adj[v].append((u, calls, ir))

    cls = {n: classify_function(n, fn_file.get(n, "")) for n in nodes}

    # BFS from all tls_crypto nodes through `other` nodes (stopping at `quic`).
    reachable_from_tls = set()
    q = deque(n for n in nodes if cls[n] == "tls_crypto")
    for n in q:
        reachable_from_tls.add(n)
    while q:
        u = q.popleft()
        for v, _, _ in adj.get(u, ()):
            if cls[v] == "other" and v not in reachable_from_tls:
                reachable_from_tls.add(v)
                q.append(v)

    quic_side = {n for n in nodes if n not in reachable_from_tls}
    shared_other = {n for n in reachable_from_tls if cls[n] == "other"}
    tls_nodes = {n for n in nodes if cls[n] == "tls_crypto"}

    # Diagnostics: check for unexpected tls -> quic edges or shared trampolines
    # (`other` nodes called by both quic_side and tls_crypto that call tls_crypto).
    reverse_tls_to_quic = []
    for (u, v), (calls, ir) in edges.items():
        if u in tls_nodes and v in quic_side and ir > 0:
            reverse_tls_to_quic.append((strip_hash(u), strip_hash(v), calls, ir))

    shared_trampolines = []
    for w in shared_other:
        called_by_quic = any(u in quic_side for u, _, _ in rev_adj.get(w, ()))
        calls_tls = [(v, c, ir) for v, c, ir in adj.get(w, ()) if v in tls_nodes and ir > 0]
        if called_by_quic and calls_tls:
            shared_trampolines.append(
                (strip_hash(w), sum(ir for _, _, ir in calls_tls), len(calls_tls))
            )

    raw_self_tls_ir = sum(self_ir.get(n, 0) for n in tls_nodes)

    boundary_tls_edges = []
    boundary_tls_ir = 0
    quic_to_shared_other_edges = []
    quic_to_shared_other_ir = 0

    for (u, v), (calls, ir) in edges.items():
        if u in quic_side:
            if v in tls_nodes:
                boundary_tls_ir += ir
                boundary_tls_edges.append((strip_hash(u), strip_hash(v), calls, ir))
            elif v in shared_other:
                quic_to_shared_other_ir += ir
                quic_to_shared_other_edges.append((strip_hash(u), strip_hash(v), calls, ir))

    quic_side_self_ir = sum(self_ir.get(n, 0) for n in quic_side)
    quic_ir = summary_ir - boundary_tls_ir
    conservation_residual = summary_ir - (
        quic_side_self_ir + quic_to_shared_other_ir + boundary_tls_ir
    )

    if boundary_tls_ir < raw_self_tls_ir:
        raise RuntimeError(
            f"boundary_tls_ir ({boundary_tls_ir:,}) < raw_self_tls_ir ({raw_self_tls_ir:,}) "
            f"in {path}; check classification / shared trampolines: {shared_trampolines[:5]}"
        )

    # Sub-bucket breakdown of quic_side_self_ir.
    sub_buckets = defaultdict(int)
    for n in quic_side:
        ir = self_ir.get(n, 0)
        if ir > 0:
            sub_buckets[sub_bucket_quic(n, fn_file.get(n, ""))] += ir
    sub_buckets["shared_std_libc_called_from_quic"] += quic_to_shared_other_ir

    # Top QUIC-side functions by self_ir + direct shared_other cost (per handshake).
    direct_shared_by_caller = defaultdict(int)
    for (u, v), (_, ir) in edges.items():
        if u in quic_side and v in shared_other:
            direct_shared_by_caller[u] += ir

    quic_fn_rows = []
    for n in quic_side:
        s_ir = self_ir.get(n, 0)
        sh_ir = direct_shared_by_caller.get(n, 0)
        comb = s_ir + sh_ir
        if comb > 0:
            quic_fn_rows.append(
                {
                    "fn": strip_hash(n),
                    "bucket": sub_bucket_quic(n, fn_file.get(n, "")),
                    "self_ir_per_hs": s_ir / iterations,
                    "shared_callees_ir_per_hs": sh_ir / iterations,
                    "combined_ir_per_hs": comb / iterations,
                }
            )
    quic_fn_rows.sort(key=lambda r: r["combined_ir_per_hs"], reverse=True)

    # Aggregate shared_other callees by callee name (e.g. malloc, free, memcpy).
    shared_by_callee = defaultdict(lambda: [0, 0])
    for _, v, calls, ir in quic_to_shared_other_edges:
        shared_by_callee[v][0] += calls
        shared_by_callee[v][1] += ir
    top_shared_callees = sorted(
        (
            {
                "fn": fn,
                "calls_per_hs": calls / iterations,
                "ir_per_hs": ir / iterations,
            }
            for fn, (calls, ir) in shared_by_callee.items()
        ),
        key=lambda r: r["ir_per_hs"],
        reverse=True,
    )

    boundary_tls_edges.sort(key=lambda e: e[3], reverse=True)
    top_tls_edges = [
        {
            "caller": u,
            "callee": v,
            "calls_per_hs": calls / iterations,
            "ir_per_hs": ir / iterations,
        }
        for u, v, calls, ir in boundary_tls_edges[:25]
    ]

    return {
        "iterations": iterations,
        "total_ir_all": summary_ir,
        "total_ir_per_hs": summary_ir / iterations,
        "tls_crypto_ir_per_hs": boundary_tls_ir / iterations,
        "raw_self_tls_ir_per_hs": raw_self_tls_ir / iterations,
        "quic_ir_per_hs": quic_ir / iterations,
        "quic_side_self_ir_per_hs": quic_side_self_ir / iterations,
        "quic_to_shared_other_ir_per_hs": quic_to_shared_other_ir / iterations,
        "conservation_residual_ir": conservation_residual,
        "conservation_residual_pct": abs(conservation_residual) / max(summary_ir, 1) * 100.0,
        "reverse_tls_to_quic": reverse_tls_to_quic[:10],
        "shared_trampolines": shared_trampolines[:10],
        "quic_sub_buckets_ir_per_hs": {
            k: v / iterations for k, v in sorted(sub_buckets.items(), key=lambda kv: -kv[1])
        },
        "top_quic_fns": quic_fn_rows[:25],
        "top_shared_other_callees": top_shared_callees[:15],
        "top_tls_boundary_edges": top_tls_edges,
    }


def callgrind_handshake_side(binary, engine, side, iterations, scratch, tag="r1"):
    """Run Valgrind Callgrind toggling only `client_hs_step` or `server_hs_step`."""
    toggle = "*client_hs_step*" if side == "client" else "*server_hs_step*"
    out = os.path.join(scratch, f"cg-hs-{engine}-{side}-{tag}.out")
    try:
        cmd = [
            "valgrind",
            "--tool=callgrind",
            f"--callgrind-out-file={out}",
            "--collect-atstart=no",
            f"--toggle-collect={toggle}",
            "--compress-strings=no",
            "--compress-pos=no",
            "--cache-sim=no",
            "--branch-sim=no",
            "--collect-systime=no",
            *HOST_OPTIONS,
            binary,
            "--handshake-count",
            engine,
            "--iterations",
            str(iterations),
        ]
        run_cmd(cmd, timeout=300)
        return analyze_callgrind(out, iterations)
    finally:
        if os.path.exists(out):
            os.remove(out)


def check_close(label, a, b):
    if a == b:
        return 0.0
    denom = max(abs(a), abs(b), 1.0)
    pct = abs(a - b) / denom * 100.0
    if pct >= DETERMINISM_PCT:
        raise RuntimeError(
            f"determinism check failed for {label}: {a} vs {b} ({pct:.4f}% >= {DETERMINISM_PCT}%)"
        )
    return pct


def render_markdown(data, elapsed_s):
    lines = []
    arch = data["arch"]
    iters = data["iterations"]
    lines.append(f"### Whole-handshake cost report (`{arch}`, {iters} Callgrind handshakes/run, {elapsed_s:.1f} s)\n")

    # 1. Instruction counts (Ir / handshake)
    lines.append("#### 1. Instruction counts per handshake (`Ir`, client and server separately)\n")
    lines.append(
        "| side | engine | total Ir | rustls+crypto Ir | QUIC-only Ir | residual % | total / best quinn | QUIC / best quinn |"
    )
    lines.append("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for side in ("client", "server"):
        best_q_total = min(
            data["callgrind"][e][side]["total_ir_per_hs"] for e in ("quinn_0_11_19", "quinn_main")
        )
        best_q_quic = min(
            data["callgrind"][e][side]["quic_ir_per_hs"] for e in ("quinn_0_11_19", "quinn_main")
        )
        for eng in COUNT_ENGINES:
            cg = data["callgrind"][eng][side]
            tot = cg["total_ir_per_hs"]
            tls = cg["tls_crypto_ir_per_hs"]
            quic = cg["quic_ir_per_hs"]
            res = cg["conservation_residual_pct"]
            r_tot = f"{tot / best_q_total:.4f}" if eng.startswith("stormpetrel") else "-"
            r_quic = f"{quic / best_q_quic:.4f}" if eng.startswith("stormpetrel") else "-"
            lines.append(
                f"| {side} | `{eng}` | {tot:,.0f} | {tls:,.0f} | {quic:,.0f} | {res:.3f}% | {r_tot} | {r_quic} |"
            )

    # 2. Allocations (handshake + post-confirmation)
    lines.append("\n#### 2. Allocations during handshake and after confirmation\n")
    lines.append(
        "| engine | c hs allocs (B) | c QUIC / TLS allocs | s hs allocs (B) | s QUIC / TLS allocs | c post-confirm | s post-confirm |"
    )
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for eng in METRIC_ENGINES:
        m = data["metrics"][eng]
        c_split = (
            f"{m['client_hs_quic_allocs']:,} / {m['client_hs_tls_allocs']:,}"
            if m["client_hs_quic_allocs"] is not None
            else "-"
        )
        s_split = (
            f"{m['server_hs_quic_allocs']:,} / {m['server_hs_tls_allocs']:,}"
            if m["server_hs_quic_allocs"] is not None
            else "-"
        )
        lines.append(
            f"| `{eng}` | {m['client_hs_allocs']:,} ({m['client_hs_bytes']:,}) | {c_split} "
            f"| {m['server_hs_allocs']:,} ({m['server_hs_bytes']:,}) | {s_split} "
            f"| {m['client_post_confirm_allocs']:,} ({m['client_post_confirm_bytes']:,}) "
            f"| {m['server_post_confirm_allocs']:,} ({m['server_post_confirm_bytes']:,}) |"
        )

    # 3. Confirmed-at-rest and peak memory
    lines.append("\n#### 3. Octets held when confirmed and at rest (100 live connections) and handshake peak\n")
    lines.append(
        "| engine | c rest total B | c struct + heap B | c QUIC / TLS B | c ep marginal B | c peak B "
        "| s rest total B | s struct + heap B | s QUIC / TLS B | s ep marginal B | s peak B |"
    )
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for eng in METRIC_ENGINES:
        m = data["metrics"][eng]
        c_qt = (
            f"{m['client_rest_quic_bytes']:,} / {m['client_rest_tls_bytes']:,}"
            if m["client_rest_quic_bytes"] is not None
            else "-"
        )
        s_qt = (
            f"{m['server_rest_quic_bytes']:,} / {m['server_rest_tls_bytes']:,}"
            if m["server_rest_quic_bytes"] is not None
            else "-"
        )
        c_ep = f"{m['client_rest_ep_marginal_bytes']:,}" if m["client_rest_ep_marginal_bytes"] is not None else "-"
        s_ep = f"{m['server_rest_ep_marginal_bytes']:,}" if m["server_rest_ep_marginal_bytes"] is not None else "-"
        lines.append(
            f"| `{eng}` | {m['client_rest_total_bytes']:,} "
            f"| {m['client_rest_struct_bytes']:,} + {m['client_rest_heap_bytes']:,} | {c_qt} | {c_ep} | {m['client_peak_bytes']:,} "
            f"| {m['server_rest_total_bytes']:,} "
            f"| {m['server_rest_struct_bytes']:,} + {m['server_rest_heap_bytes']:,} | {s_qt} | {s_ep} | {m['server_peak_bytes']:,} |"
        )

    # 4. Datagrams and octets on the wire
    lines.append("\n#### 4. Datagrams and octets on the wire (at confirmation and after settlement)\n")
    lines.append(
        "| engine | confirm ms | c confirm dgrams (B) | s confirm dgrams (B) "
        "| settled ms | c settled dgrams (B) | s settled dgrams (B) | total settled dgrams (B) |"
    )
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for eng in METRIC_ENGINES:
        m = data["metrics"][eng]
        tot_dg = m["settled_client_tx_datagrams"] + m["settled_server_tx_datagrams"]
        tot_b = m["settled_client_tx_bytes"] + m["settled_server_tx_bytes"]
        lines.append(
            f"| `{eng}` | {m['confirm_sim_ns'] / 1e6:.1f} "
            f"| {m['confirm_client_tx_datagrams']} ({m['confirm_client_tx_bytes']:,}) "
            f"| {m['confirm_server_tx_datagrams']} ({m['confirm_server_tx_bytes']:,}) "
            f"| {m['settled_sim_ns'] / 1e6:.1f} "
            f"| {m['settled_client_tx_datagrams']} ({m['settled_client_tx_bytes']:,}) "
            f"| {m['settled_server_tx_datagrams']} ({m['settled_server_tx_bytes']:,}) "
            f"| {tot_dg} ({tot_b:,}) |"
        )

    # 5. QUIC sub-bucket breakdown and top functions per engine & side
    lines.append("\n#### 5. Function attribution (`Ir` per handshake)\n")
    for side in ("client", "server"):
        lines.append(f"##### {side.capitalize()} QUIC-only sub-buckets (`Ir` / handshake)\n")
        for eng in COUNT_ENGINES:
            sb = data["callgrind"][eng][side]["quic_sub_buckets_ir_per_hs"]
            parts = ", ".join(f"`{k}`={v:,.0f}" for k, v in sb.items())
            lines.append(f"- `{eng}`: {parts}")

        for eng in ("stormpetrel", "quinn_0_11_19", "quinn_main"):
            limit = 20 if eng == "stormpetrel" else 12
            lines.append(
                f"\n##### {side.capitalize()} top {limit} `{eng}` QUIC-side functions (self + direct std/libc callees)\n"
            )
            lines.append("| function | bucket | self Ir/hs | std/libc callees Ir/hs | combined Ir/hs |")
            lines.append("| --- | --- | ---: | ---: | ---: |")
            for row in data["callgrind"][eng][side]["top_quic_fns"][:limit]:
                lines.append(
                    f"| `{row['fn']}` | `{row['bucket']}` | {row['self_ir_per_hs']:,.0f} "
                    f"| {row['shared_callees_ir_per_hs']:,.0f} | {row['combined_ir_per_hs']:,.0f} |"
                )

        lines.append(f"\n##### {side.capitalize()} top 10 shared std/libc callees from QUIC (`stormpetrel` vs `quinn_main`)\n")
        for eng in ("stormpetrel", "quinn_0_11_19", "quinn_main"):
            callees = data["callgrind"][eng][side]["top_shared_other_callees"][:10]
            summary = ", ".join(f"`{c['fn']}`={c['ir_per_hs']:,.0f} ({c['calls_per_hs']:.1f}x)" for c in callees)
            lines.append(f"- `{eng}`: {summary}")

        lines.append(f"\n##### {side.capitalize()} top 15 `quic -> tls_crypto` boundary calls (`stormpetrel` vs `quinn_main`)\n")
        for eng in ("stormpetrel", "quinn_0_11_19", "quinn_main"):
            lines.append(f"- `{eng}`:")
            for e in data["callgrind"][eng][side]["top_tls_boundary_edges"][:15]:
                lines.append(
                    f"  - `{e['caller']}` -> `{e['callee']}`: {e['ir_per_hs']:,.0f} Ir/hs ({e['calls_per_hs']:.1f} calls/hs)"
                )
        lines.append("")

    # 6. Determinism summary
    lines.append("#### 6. Run-to-run determinism (< 0.1%)\n")
    for item in data["determinism_checked"]:
        lines.append(
            f"- `{item['engine']}` ({item['side']}): r1={item['ir1']:,} vs r2={item['ir2']:,} "
            f"(drift {item['drift_pct']:.4f}%)"
        )

    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--iterations", type=int, default=10)
    ap.add_argument(
        "--out-json",
        default=os.path.join(HERE, "target", "handshake-cost-readings.json"),
    )
    ap.add_argument(
        "--out-md",
        default=os.path.join(HERE, "target", "handshake-cost-report.md"),
    )
    args = ap.parse_args()

    started = time.monotonic()

    print("handshake-cost: running gate self-test...")
    print(run_cmd([sys.executable, os.path.join(HERE, "gate_selftest.py")]).strip())

    print("handshake-cost: building harness...")
    run_cmd(["cargo", "build", "--manifest-path", os.path.join(HERE, "Cargo.toml"), "--release"])
    binary = os.path.join(HERE, "target", "release", "against")

    data = {
        "arch": platform.machine(),
        "iterations": args.iterations,
        "metrics": {},
        "callgrind": {e: {} for e in COUNT_ENGINES},
        "determinism_checked": [],
    }

    print("handshake-cost: measuring native handshake metrics (x2 for determinism)...")
    for eng in METRIC_ENGINES:
        m1 = json.loads(run_cmd([binary, "--handshake-metrics", eng]))
        m2 = json.loads(run_cmd([binary, "--handshake-metrics", eng]))
        for key, val in m1.items():
            if key == "settled_fingerprint":
                if val != m2[key]:
                    raise RuntimeError(
                        f"determinism check failed for metrics.{eng}.settled_fingerprint: "
                        f"{val} vs {m2[key]}"
                    )
            elif isinstance(val, (int, float)) and not isinstance(val, bool):
                check_close(f"metrics.{eng}.{key}", float(val), float(m2[key]))
        data["metrics"][eng] = m1
        print(
            f"  metrics {eng:<20} "
            f"c_allocs={m1['client_hs_allocs']:>4} ({m1['client_hs_bytes']:>7,} B) "
            f"s_allocs={m1['server_hs_allocs']:>4} ({m1['server_hs_bytes']:>7,} B) "
            f"c_rest={m1['client_rest_total_bytes']:>7,} B "
            f"s_rest={m1['server_rest_total_bytes']:>7,} B "
            f"wire={m1['settled_client_tx_datagrams']}+{m1['settled_server_tx_datagrams']} dgrams "
            f"({m1['settled_client_tx_bytes'] + m1['settled_server_tx_bytes']:,} B)"
        )

    with tempfile.TemporaryDirectory() as scratch:
        print(
            f"handshake-cost: running Callgrind ({args.iterations} handshakes/run, "
            f"{args.jobs} workers)..."
        )
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            main_futs = {}
            for eng in COUNT_ENGINES:
                for side in ("client", "server"):
                    fut = pool.submit(
                        callgrind_handshake_side, binary, eng, side, args.iterations, scratch, "r1"
                    )
                    main_futs[fut] = (eng, side)

            det_futs = {}
            for eng in DETERMINISM_COUNT_ENGINES:
                for side in ("client", "server"):
                    fut = pool.submit(
                        callgrind_handshake_side, binary, eng, side, args.iterations, scratch, "r2"
                    )
                    det_futs[fut] = (eng, side)

            for fut in concurrent.futures.as_completed(main_futs):
                eng, side = main_futs[fut]
                res = fut.result()
                data["callgrind"][eng][side] = res
                warn = ""
                if res["reverse_tls_to_quic"] or res["shared_trampolines"]:
                    warn = (
                        f"  [DIAG rev={len(res['reverse_tls_to_quic'])} "
                        f"tramp={len(res['shared_trampolines'])}]"
                    )
                print(
                    f"  cg {eng:<20} {side:<6} total={res['total_ir_per_hs']:>10,.0f} "
                    f"tls={res['tls_crypto_ir_per_hs']:>10,.0f} "
                    f"quic={res['quic_ir_per_hs']:>9,.0f} "
                    f"res={res['conservation_residual_pct']:.3f}%{warn}"
                )

            print("handshake-cost: checking Callgrind run-to-run determinism (< 0.1%)...")
            for fut in concurrent.futures.as_completed(det_futs):
                eng, side = det_futs[fut]
                r2 = fut.result()
                r1 = data["callgrind"][eng][side]
                drift = check_close(
                    f"callgrind.{eng}.{side}.total_ir",
                    float(r1["total_ir_all"]),
                    float(r2["total_ir_all"]),
                )
                check_close(
                    f"callgrind.{eng}.{side}.quic_ir",
                    float(r1["quic_ir_per_hs"]),
                    float(r2["quic_ir_per_hs"]),
                )
                data["determinism_checked"].append(
                    {
                        "engine": eng,
                        "side": side,
                        "ir1": r1["total_ir_all"],
                        "ir2": r2["total_ir_all"],
                        "drift_pct": drift,
                    }
                )
            print("handshake-cost: determinism check passed (< 0.1% on every counted metric).")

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


if __name__ == "__main__":
    main()
