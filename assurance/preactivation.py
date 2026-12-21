"""Verify candidate-bound, signed preactivation evidence without granting admission."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from diagcore.assurance import (
    CAPSULE_GATE_PURPOSE, resolve_trusted_public_keys,
    temporal_attestation_check, verify_signed_attestation,
)
from profiles.security.support.capsule_manager import (
    release_required_gate_checks, normalize_gate_results, gate_is_release_acceptable,
)

SCHEMA = "kx.offline-preactivation-gate.v1"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


def verify_preactivation(payload, envelope, cfg, target_root):
    """Require exact candidate, scope, image kind, valid key, all checks and freshness."""
    cm = cfg.get("capsule_manager", {})
    if not isinstance(payload, dict) or payload.get("schema") != SCHEMA:
        return False, "Wrong preactivation evidence schema"
    subject = payload.get("subject")
    if not isinstance(subject, dict):
        return False, "Missing preactivation subject"
    expected_id = cm.get("preactivation_capsule_id")
    expected_kind = cm.get("preactivation_image_identity_kind")
    if (
        not isinstance(expected_id, str) or not expected_id
        or expected_kind not in {"docker-id", "config-digest"}
        or not cm.get("instance_id")
        or subject.get("stage") != "preactivation"
        or subject.get("instance_id") != cm["instance_id"]
        or subject.get("capsule_id") != expected_id
        or subject.get("image_identity_kind") != expected_kind
    ):
        return False, "Preactivation scope or candidate mismatch"
    manifest = subject.get("manifest_digest")
    images = subject.get("image_digests")
    measured = subject.get("release_identity")
    if (
        not isinstance(manifest, str) or not _DIGEST.fullmatch(manifest)
        or not isinstance(images, list) or not images
        or any(not isinstance(i, str) or not _DIGEST.fullmatch(i) for i in images)
        or sorted(set(images)) != images
        or not isinstance(measured, dict)
        or measured.get("capsule_digest") != manifest
        or measured.get("capsule_digests") != [manifest]
        or measured.get("image_digests") != images
        or "capsule_digest" in subject
    ):
        return False, "Invalid measured preactivation identity"
    try:
        required = release_required_gate_checks(cfg)
        results = normalize_gate_results(payload)
        acceptable, _ = gate_is_release_acceptable(
            payload, unknown_is_blocking=True, required_checks=required)
        if (
            not acceptable or payload.get("status") != "PASS"
            or len(results) != len({r["check"] for r in results})
            or any(r["status"] != "PASS" for r in results)
        ):
            return False, "Preactivation requires every check PASS"
        keys = resolve_trusted_public_keys(
            cm.get("security_gate_trusted_public_keys"), base=Path(target_root))
        ok, _ = verify_signed_attestation(payload, envelope, purpose=CAPSULE_GATE_PURPOSE,
                                          public_keys=keys, signature_required=True)
        max_age = min(900, int(cm.get("security_gate_max_age_seconds", 900)))
        if max_age <= 0 or not payload.get("expires_at"):
            return False, "Invalid evidence lifetime"
        fresh, _ = temporal_attestation_check(payload, max_age_seconds=max_age)
        if not ok or not fresh:
            return False, "Preactivation signature or freshness invalid"
    except (TypeError, ValueError, OSError):
        return False, "Invalid preactivation configuration or evidence"
    return True, "Verified preactivation evidence"
