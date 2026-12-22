"""Additional requirements for an already cryptographically verified authorization.

This module never admits a release and cannot downgrade a denied verdict.
The Agent calls it ONLY after the independent strict PEP returns success.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from . import profile_v69 as v69

MAX_REINFORCED_AGE_SECONDS = 900


def verify_reinforced_authorization(verdict: dict[str, Any], *, now: datetime | None = None) -> tuple[bool, str]:
    """Demand a fresh full release-all campaign on the already verified subject."""
    if verdict.get("campaign") != "release-all" or verdict.get("verdict") != "PASS":
        return False, "reinforced qualification requires a release-all PASS"
    auth = verdict.get("authorization")
    if not isinstance(auth, dict):
        return False, "missing authorization"
    if auth.get("policy_version") in v69.POLICIES:
        if auth.get("policy_version") != v69.REINFORCED or not v69.valid_signed_scope(
                verdict, v69.REINFORCED, verdict.get("release_set") or {}):
            return False, "V6.9 reinforced requires complete exact 53-contract scope"
    if auth.get("policy_version") == "konnaxion-security-policy-v68":
        lifecycle = verdict.get("qualification_lifecycle")
        if not isinstance(lifecycle, dict) or lifecycle.get("mode") != "reinforced" or lifecycle.get("reused") != []:
            return False, "reinforced qualification requires exact fresh evidence"
    try:
        issued = datetime.fromisoformat(str(auth["issued_at"]).replace("Z", "+00:00"))
        current = now or datetime.now(timezone.utc)
        if issued.tzinfo is None or current.tzinfo is None:
            raise ValueError("timezone required")
        age = (current - issued).total_seconds()
    except (KeyError, ValueError, TypeError, OverflowError):
        return False, "invalid authorization timestamp"
    if not 0 <= age <= MAX_REINFORCED_AGE_SECONDS:
        return False, "reinforced qualification requires a fresh signed release-all (15 min)"
    return True, "fresh full qualification"
