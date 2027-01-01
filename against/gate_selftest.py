#!/usr/bin/env python3
"""Self-test proving every failure mode of `against/gate.py`.

Verifies:
1. A baseline within [-2%, +1%] passes (exit 0).
2. A +5% instruction regression turns red (exit 1).
3. A -5% instruction improvement triggers the ratchet and prints the new line (exit 2).
4. A single post-start allocation in a `stormpetrel` row turns red (exit 1).
5. A `stormpetrel` connection row exceeding `max_memory_bytes` turns red (exit 1).
"""

import copy
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
GATE = os.path.join(HERE, "gate.py")


def run_gate(limits_text, readings):
    with tempfile.TemporaryDirectory() as tmp:
        lim_path = os.path.join(tmp, "limits.toml")
        rd_path = os.path.join(tmp, "readings.json")
        with open(lim_path, "w", encoding="utf-8") as fh:
            fh.write(limits_text)
        with open(rd_path, "w", encoding="utf-8") as fh:
            json.dump(readings, fh)
        return subprocess.run(
            [sys.executable, GATE, "--limits", lim_path, "--readings", rd_path],
            capture_output=True,
            text=True,
        )


def main():
    limits_text = "[ratios]\nquic_short_header = 0.5000\n"
    base_readings = {
        "codec": {
            "quic_short_header": {
                "stormpetrel": {"ir_per_op": 500.0, "client_allocs_post_hs": 0, "server_allocs_post_hs": 0},
                "quinn_0_11_19": {"ir_per_op": 1000.0},
                "quinn_main": {"ir_per_op": 1050.0},
            }
        },
        "conn": {},
    }

    # 1. Baseline passes.
    res = run_gate(limits_text, base_readings)
    assert res.returncode == 0, f"expected baseline pass, got {res.returncode}:\n{res.stdout}\n{res.stderr}"

    # 2. +5% more instructions -> RED (exit 1).
    reg = copy.deepcopy(base_readings)
    reg["codec"]["quic_short_header"]["stormpetrel"]["ir_per_op"] = 525.0
    res = run_gate(limits_text, reg)
    assert res.returncode == 1, f"expected +5% regression exit 1, got {res.returncode}"
    assert "REGRESSION [quic_short_header]" in res.stderr, res.stderr

    # 3. -5% fewer instructions -> RATCHET (exit 2) and prints exact new line.
    imp = copy.deepcopy(base_readings)
    imp["codec"]["quic_short_header"]["stormpetrel"]["ir_per_op"] = 475.0
    res = run_gate(limits_text, imp)
    assert res.returncode == 2, f"expected -5% ratchet exit 2, got {res.returncode}"
    assert "RATCHET [quic_short_header]" in res.stderr, res.stderr
    assert "quic_short_header = 0.4750" in res.stderr, res.stderr

    # 4. 1 allocation after start -> RED (exit 1).
    alloc_bad = copy.deepcopy(base_readings)
    alloc_bad["codec"]["quic_short_header"]["stormpetrel"]["client_allocs_post_hs"] = 1
    res = run_gate(limits_text, alloc_bad)
    assert res.returncode == 1, f"expected post-start alloc fail exit 1, got {res.returncode}"
    assert "ALLOC FAIL" in res.stderr, res.stderr

    # 5. Peak memory above Limits::max_memory -> RED (exit 1).
    mem_bad = copy.deepcopy(base_readings)
    mem_bad["conn"]["bulk"] = {
        "stormpetrel": {
            "client_allocs_post_hs": 0,
            "server_allocs_post_hs": 0,
            "client_peak_bytes": 65_536,
            "server_peak_bytes": 40_000,
            "max_memory_bytes": 60_000,
        }
    }
    res = run_gate(limits_text, mem_bad)
    assert res.returncode == 1, f"expected memory fail exit 1, got {res.returncode}"
    assert "MEMORY FAIL" in res.stderr, res.stderr

    print("gate_selftest: all 5 proofs passed (baseline ok, +5% red, -5% ratchet, alloc red, memory red).")


if __name__ == "__main__":
    main()
