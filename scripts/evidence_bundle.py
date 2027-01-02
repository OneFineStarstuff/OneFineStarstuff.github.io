#!/usr/bin/env python3
"""Build and verify a deterministic evidence bundle with a SHA-256 Merkle root.

Fail-closed by construction:
  * an empty evidence directory is an error, not an empty success;
  * verify recomputes every digest from bytes and refuses on any mismatch;
  * paths are sorted so the root is reproducible across machines.

Merkle construction (domain-separated, SHA-256):
  leaf     = sha256(0x00 || sha256(file_bytes))
  internal = sha256(0x01 || left || right)
  odd level: the last node is paired with itself
  single leaf: the root is the leaf itself
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def iter_files(root: Path, exclude: Path | None):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if exclude is not None and p.resolve() == exclude.resolve():
                continue
            yield p


def build_manifest(root: Path, exclude: Path | None) -> dict:
    files = []
    leaves = []
    for p in iter_files(root, exclude):
        rel = p.relative_to(root).as_posix()
        data = p.read_bytes()
        digest = sha256_bytes(data)
        files.append({"path": rel, "bytes": len(data), "sha256": digest.hex()})
        leaves.append(sha256_bytes(LEAF_PREFIX + digest))

    if not leaves:
        raise SystemExit(
            "FAIL: evidence directory is empty; refusing to seal an empty bundle"
        )

    level = leaves[:]
    if len(level) == 1:
        root_digest = level[0]
    else:
        while len(level) > 1:
            if len(level) % 2 == 1:
                level.append(level[-1])
            level = [
                sha256_bytes(NODE_PREFIX + level[i] + level[i + 1])
                for i in range(0, len(level), 2)
            ]
        root_digest = level[0]

    return {
        "schema": "evidence-bundle/v0",
        "algorithm": "sha256",
        "merkle_root": root_digest.hex(),
        "file_count": len(files),
        "files": files,
    }


def verify(root: Path, manifest_path: Path) -> int:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != "evidence-bundle/v0":
        print("FAIL: unsupported manifest schema", manifest.get("schema"))
        return 1
    rebuilt = build_manifest(root, manifest_path)
    ok = True
    if rebuilt["file_count"] != manifest.get("file_count"):
        print(
            f"FAIL: file_count {manifest.get('file_count')} != {rebuilt['file_count']}"
        )
        ok = False
    expected = {f["path"]: f for f in manifest.get("files", [])}
    for f in rebuilt["files"]:
        exp = expected.get(f["path"])
        if exp is None:
            print(f"FAIL: unexpected file in bundle: {f['path']}")
            ok = False
        elif exp["sha256"] != f["sha256"]:
            print(f"FAIL: digest mismatch: {f['path']}")
            ok = False
    for path in expected:
        if path not in {f["path"] for f in rebuilt["files"]}:
            print(f"FAIL: file missing from bundle: {path}")
            ok = False
    if rebuilt["merkle_root"] != manifest.get("merkle_root"):
        expected_root = manifest.get("merkle_root")
        print(f"FAIL: merkle_root {expected_root} != {rebuilt['merkle_root']}")
        ok = False
    if ok:
        root_hex = rebuilt["merkle_root"]
        print(f"PASS: {rebuilt['file_count']} files verified, merkle_root={root_hex}")
        return 0
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build manifest and merkle root")
    b.add_argument("--dir", required=True)
    b.add_argument("--out", required=True)
    v = sub.add_parser("verify", help="recompute and compare")
    v.add_argument("--dir", required=True)
    v.add_argument("--manifest", required=True)
    args = ap.parse_args()

    if args.cmd == "build":
        root = Path(args.dir)
        out = Path(args.out)
        manifest = build_manifest(root, out)
        out.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        root_hex = manifest["merkle_root"]
        print(f"PASS: sealed {manifest['file_count']} files, merkle_root={root_hex}")
        return 0

    return verify(Path(args.dir), Path(args.manifest))


if __name__ == "__main__":
    sys.exit(main())
