"""Preserve known diagnostic outputs without changing the signed source tree."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat

GENERATED = {
    "N04": ("backend/routes.csv", "backend/routes.json",
            "frontend/frontend_endpoints.csv", "frontend/frontend_endpoints.json"),
    "N10": ("backend/routes.csv", "backend/routes.json",
            "frontend/frontend_endpoints.csv", "frontend/frontend_endpoints.json"),
}


def _file(root: Path, relative: str) -> Path:
    root = root.resolve(strict=True)
    p = root / relative
    if p.parent.resolve(strict=True) != p.parent or p.is_symlink():
        raise RuntimeError(f"Unsafe diagnostic output: {relative}")
    if p.exists() and not stat.S_ISREG(p.lstat().st_mode):
        raise RuntimeError(f"Not a regular diagnostic output: {relative}")
    return p


def snapshot_generated(root: Path, level: str) -> dict[str, bytes | None]:
    saved = {}
    for relative in GENERATED.get(level, ()):
        # A target without this subsystem has no corresponding scanner output.
        if not (root / relative).parent.exists():
            continue
        p = _file(root, relative)
        saved[relative] = p.read_bytes() if p.exists() else None
    return saved


def preserve_generated(root: Path, snapshot: dict[str, bytes | None],
                       evidence_dir: Path) -> list[dict]:
    """Archive changed outputs, then restore originals before any later level.

    Not a Git ignore rule. Every other tracked mutation remains subject to
    the runner's existing protection. The target must not be edited concurrently.
    """
    result = []
    for relative, before in snapshot.items():
        p = _file(root, relative)
        after = p.read_bytes() if p.exists() else None
        if before == after:
            continue
        receipt = {"path": relative,
                   "before_sha256": hashlib.sha256(before).hexdigest() if before is not None else None,
                   "generated_sha256": hashlib.sha256(after).hexdigest() if after is not None else None}
        if after is not None:
            out = evidence_dir / relative
            out.parent.mkdir(parents=True, exist_ok=True)
            if out.exists() or out.is_symlink():
                raise RuntimeError(f"Generated output archive already exists: {relative}")
            with out.open("xb") as f:
                f.write(after)
            receipt["artifact"] = relative
        if before is None:
            p.unlink()
        else:
            p.write_bytes(before)
        result.append(receipt)
    if result:
        (evidence_dir / "manifest.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result
