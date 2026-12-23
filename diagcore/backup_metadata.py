"""Read-only metadata collection for protected backup directories."""
from __future__ import annotations
import math
import shlex


def metadata_script(paths: list[str]) -> str:
    blocks = ["set -Eeuo pipefail"]
    for path in paths:
        blocks.append(f"p={shlex.quote(path)}")
        blocks.append(r'''
if [ ! -e "$p" ]; then
    printf 'MISSING|%s\n' "$p"
elif [ ! -d "$p" ] || [ -L "$p" ]; then
    printf 'INVALID|%s\n' "$p"
else
    # No suppression of find errors, and sed consumes all input (pipefail safe).
    latest=$(find "$p" -type f -printf '%T@|%s|%p\n' | sort -nr | sed -n '1p')
    if [ -n "$latest" ]; then
        printf 'FOUND|%s|%s\n' "$p" "$latest"
    else
        printf 'EMPTY|%s\n' "$p"
    fi
fi
''')
    return "\n".join(blocks) + "\n"


def evaluate_metadata(paths: list[str], output: str, now: float, max_age_hours: float):
    rows, stale, bad = [], [], []
    seen = set()
    expected = set(paths)
    if not expected or len(expected) != len(paths) or not math.isfinite(max_age_hours) or max_age_hours <= 0:
        return False, rows, stale, ["Invalid backup metadata scope"]
    for line in output.splitlines():
        if not line.strip():
            continue
        parts = line.split("|", 4)
        if len(parts) < 2 or parts[1] not in expected or parts[1] in seen:
            bad.append("Unexpected or duplicate metadata row")
            continue
        path = parts[1]
        seen.add(path)
        if parts[0] != "FOUND" or len(parts) != 5:
            bad.append(line)
            continue
        try:
            ts = float(parts[2]); size = int(parts[3])
            age = (now - ts) / 3600
            if not math.isfinite(ts) or size <= 0 or not parts[4].startswith(path.rstrip("/") + "/"):
                raise ValueError("Invalid metadata")
        except (TypeError, ValueError, OverflowError):
            bad.append("Invalid backup metadata: " + path)
            continue
        row = {"base": path, "mtime_epoch": parts[2], "size": size,
               "path": parts[4], "age_hours": round(age, 2)}
        rows.append(row)
        if age > max_age_hours or age < -5/60:
            stale.append(row)
    bad.extend("Missing metadata row: " + path for path in sorted(expected - seen))
    return bool(rows) and not bad and not stale, rows, stale, bad
