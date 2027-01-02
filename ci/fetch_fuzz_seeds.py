#!/usr/bin/env python3
"""Fetch, verify, and stage external QUIC fuzz seed corpora for nightly fuzzing.

Seeds are never checked into this repository. This script checks out only the
selected corpus directories from pinned upstream commits into a temporary work
directory, verifies the exact Git commit SHA and canonical SHA-256 manifest
checksum of every corpus file (failing closed on any mismatch), and stages
target-adapted seeds into `--out-dir/<target>/`.
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

SOURCES: tuple[dict[str, object], ...] = (
    {
        "name": "quiche",
        "repo": "cloudflare/quiche",
        "url": "https://github.com/cloudflare/quiche.git",
        "commit": "39247d722b59b470723cc4dad51ed2bad9f63d46",
        "licence": "BSD-2-Clause",
        "paths": (
            "fuzz/corpus/packet_recv_client",
            "fuzz/corpus/packet_recv_server",
            "fuzz/corpus/packets_recv_server",
            "fuzz/corpus/packets_posths_server",
        ),
        "expected_files": 1343,
        "expected_bytes": 1779983,
        "expected_sha256": "b6b2354c3c655e7b4dd849810d443d68be98345a9d4d3aa40498ab956d1b8d88",
    },
    {
        "name": "neqo",
        "repo": "mozilla/neqo",
        "url": "https://github.com/mozilla/neqo.git",
        "commit": "13a1df0d653c807d11c7f6148ac13225550a4e5f",
        "licence": "MIT OR Apache-2.0",
        "paths": (
            "fuzz/corpus/tparams",
            "fuzz/corpus/frame",
            "fuzz/corpus/client_initial",
            "fuzz/corpus/server_initial",
            "fuzz/corpus/packet",
        ),
        "expected_files": 214,
        "expected_bytes": 114852,
        "expected_sha256": "c4ef6be62167a590fa64364e5ef34e56548d4ebf3b7ed79da47c342c9bb5a19c",
    },
    {
        "name": "tquic",
        "repo": "Tencent/tquic",
        "url": "https://github.com/Tencent/tquic.git",
        "commit": "938e90adb460b5ff08b2bc6d11a3e1ba52c27a8d",
        "licence": "Apache-2.0",
        "paths": (
            "fuzz/corpus/client_conn",
            "fuzz/corpus/server_conn",
        ),
        "expected_files": 109,
        "expected_bytes": 3054,
        "expected_sha256": "fb04d89fb49603d264f7507b2756b65e4a1e97b9d15d3a5b0e470835f0b067e6",
    },
)

# `stormpetrel-proto/fuzz/fuzz_targets/datagram.rs` consumes byte 0 as
# `local_cid_len = sel % 21`. Upstream datagram corpora use 20-byte local CIDs.
DATAGRAM_CID_LEN_PREFIX = b"\x14"
QUICHE_MULTI_DELIM = b"fuzz"


def run_git(repo_dir: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return proc.stdout.strip()


def sparse_checkout(src: dict[str, object], dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    url = str(src["url"])
    commit = str(src["commit"])
    paths = tuple(src["paths"])  # type: ignore[arg-type]

    run_git(dest, "init", "-q")
    run_git(dest, "config", "core.symlinks", "false")
    run_git(dest, "remote", "add", "origin", url)
    run_git(dest, "sparse-checkout", "init", "--cone")
    run_git(dest, "sparse-checkout", "set", *paths)
    run_git(dest, "fetch", "--depth=1", "--filter=blob:none", "origin", commit)
    run_git(dest, "checkout", "-q", "--detach", "FETCH_HEAD")

    actual_head = run_git(dest, "rev-parse", "HEAD")
    if actual_head != commit:
        raise RuntimeError(
            f"{src['repo']}: checked out {actual_head}, expected pinned commit {commit}"
        )


def verify_manifest(src: dict[str, object], root: Path) -> dict[str, list[bytes]]:
    paths = tuple(src["paths"])  # type: ignore[arg-type]
    entries: list[str] = []
    corpora: dict[str, list[bytes]] = {}
    total_bytes = 0

    for rel_dir in sorted(paths):
        full_dir = root / rel_dir
        if not full_dir.is_dir():
            raise RuntimeError(f"{src['repo']}: missing corpus directory {rel_dir}")
        corpus_blobs: list[bytes] = []
        for dirpath, dirnames, filenames in os.walk(full_dir):
            dirnames.sort()
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                if p.is_symlink():
                    raise RuntimeError(f"{src['repo']}: unexpected symlink {p}")
                if not p.is_file():
                    continue
                data = p.read_bytes()
                rel_file = p.relative_to(root).as_posix()
                digest = hashlib.sha256(data).hexdigest()
                entries.append(f"{digest}  {rel_file}\n")
                total_bytes += len(data)
                corpus_blobs.append(data)
        corpora[rel_dir] = corpus_blobs

    entries.sort()
    actual_sha256 = hashlib.sha256("".join(entries).encode("utf-8")).hexdigest()
    expected_files = int(src["expected_files"])  # type: ignore[arg-type]
    expected_bytes = int(src["expected_bytes"])  # type: ignore[arg-type]
    expected_sha256 = str(src["expected_sha256"])

    if (
        len(entries) != expected_files
        or total_bytes != expected_bytes
        or actual_sha256 != expected_sha256
    ):
        raise RuntimeError(
            f"{src['repo']} manifest mismatch: "
            f"files={len(entries)} (expected {expected_files}), "
            f"bytes={total_bytes} (expected {expected_bytes}), "
            f"sha256={actual_sha256} (expected {expected_sha256})"
        )

    print(
        f"verified {src['repo']} @ {str(src['commit'])[:12]}: "
        f"{len(entries)} files, {total_bytes} B, sha256={actual_sha256[:16]}..."
    )
    return corpora


def stage_blob(out_dir: Path, target: str, data: bytes, seen: dict[str, set[str]]) -> None:
    if not data:
        return
    digest = hashlib.sha256(data).hexdigest()
    bucket = seen.setdefault(target, set())
    if digest in bucket:
        return
    bucket.add(digest)
    target_dir = out_dir / target
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / digest[:24]).write_bytes(data)


def stage_all(loaded: dict[str, dict[str, list[bytes]]], out_dir: Path) -> dict[str, int]:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    seen: dict[str, set[str]] = {}

    # 1. transport_params (raw RFC 9000 §18 TLV block)
    for blob in loaded["neqo"]["fuzz/corpus/tparams"]:
        stage_blob(out_dir, "transport_params", blob, seen)

    # 2. payload (raw RFC 9000 §19 frame sequence) and stream_frames (1-byte cfg + frames)
    for blob in loaded["neqo"]["fuzz/corpus/frame"]:
        stage_blob(out_dir, "payload", blob, seen)
        stage_blob(out_dir, "stream_frames", b"\x00" + blob, seen)
        stage_blob(out_dir, "stream_frames", b"\x01" + blob, seen)
    for blob in loaded["neqo"]["fuzz/corpus/client_initial"]:
        stage_blob(out_dir, "payload", blob, seen)
        stage_blob(out_dir, "stream_frames", b"\x00" + blob, seen)
    for blob in loaded["neqo"]["fuzz/corpus/server_initial"]:
        stage_blob(out_dir, "payload", blob, seen)
        stage_blob(out_dir, "stream_frames", b"\x01" + blob, seen)

    # 3. datagram (1-byte local_cid_len=20 prefix + raw QUIC UDP datagram)
    for repo_name, corpus_path in (
        ("quiche", "fuzz/corpus/packet_recv_client"),
        ("quiche", "fuzz/corpus/packet_recv_server"),
        ("neqo", "fuzz/corpus/packet"),
        ("tquic", "fuzz/corpus/client_conn"),
        ("tquic", "fuzz/corpus/server_conn"),
    ):
        for blob in loaded[repo_name][corpus_path]:
            stage_blob(out_dir, "datagram", DATAGRAM_CID_LEN_PREFIX + blob, seen)

    # Multi-datagram transcripts separated by ASCII b"fuzz"
    for corpus_path in (
        "fuzz/corpus/packets_recv_server",
        "fuzz/corpus/packets_posths_server",
    ):
        for blob in loaded["quiche"][corpus_path]:
            for chunk in blob.split(QUICHE_MULTI_DELIM):
                if chunk:
                    stage_blob(out_dir, "datagram", DATAGRAM_CID_LEN_PREFIX + chunk, seen)

    return {target: len(digests) for target, digests in sorted(seen.items())}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        required=True,
        type=Path,
        help="Destination directory where <target>/ seed folders will be staged",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="Temporary directory for sparse Git checkouts (required without --local-root)",
    )
    parser.add_argument(
        "--local-root",
        type=Path,
        default=None,
        help="Optional directory containing pre-fetched <name>/ checkouts for offline verification",
    )
    args = parser.parse_args()

    if args.local_root is None and args.work_dir is None:
        parser.error("either --work-dir or --local-root must be provided")

    loaded: dict[str, dict[str, list[bytes]]] = {}
    for src in SOURCES:
        name = str(src["name"])
        if args.local_root is not None:
            repo_dir = args.local_root / name
        else:
            assert args.work_dir is not None
            repo_dir = args.work_dir / name
            sparse_checkout(src, repo_dir)
        loaded[name] = verify_manifest(src, repo_dir)

    counts = stage_all(loaded, args.out_dir)
    print("staged unique seeds per target:")
    for target, count in counts.items():
        print(f"  {target}: {count}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
