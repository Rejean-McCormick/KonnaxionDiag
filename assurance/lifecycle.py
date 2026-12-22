"""V6.8: narrowly scoped reuse of signed, already performed qualifications.

Never accept a new release subject without a fresh independent verdict. Automatic
reuse is intentionally limited to identical measured bytes (only Git commit
metadata may differ); all substantive changes need an exact new attestation or
a real, independently signed delta assessment of the new subject.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any
from assurance.attestation import validate_universal_attestation
from assurance.release_set import _sha256_json, validate_release_set
from diagcore.assurance import parse_time

POLICY_VERSION = "konnaxion-security-policy-v68"
SCOPE_SCHEMA = "konnaxiondiag.equivalent-evidence-scope.v1"


def equivalent_scope(release_set: dict, cfg: dict, evidence_type: str, expected_policy_digest: str | None) -> dict | None:
    lc = cfg.get("qualification_lifecycle") or {}
    if not isinstance(lc, dict) or lc.get("enabled") is not True or lc.get("mode") != "standard":
        return None
    if cfg.get("release_gate", {}).get("authorization", {}).get("policy_version") != POLICY_VERSION:
        return None
    allowed = lc.get("reusable_evidence_types", [])
    if not isinstance(allowed, list) or evidence_type not in allowed:
        return None
    if not expected_policy_digest or not all(isinstance(lc.get(k), str) and lc[k].strip() for k in
                                            ("environment_id", "trust_epoch", "revocation_epoch")):
        return None
    if cfg.get("capsule_manager", {}).get("preactivation_required") is not True:
        return None
    ok, _ = validate_release_set(release_set, require_complete=True)
    ident = release_set.get("identity", {})
    # Reject structurally incomplete identities, even if a caller claims complete.
    required = ("source_commit_sha", "source_tree_digest", "capsule_digests", "image_digests",
                "runtime_pack_digest", "policy_bundle_digest", "infra_manifest_digest",
                "sbom_digest", "provenance_digest")
    if not ok or release_set.get("problems") != [] or not all(ident.get(k) for k in required):
        return None
    subjects = release_set.get("capsule_subjects")
    if not isinstance(subjects, list) or len(subjects) != 1 or not isinstance(subjects[0], dict) or subjects[0].get("release_identity") != ident:
        return None
    gate_subject = subjects[0]
    target_context = {k: gate_subject.get(k) for k in ("instance_id", "capsule_id", "stage", "image_identity_kind")}
    if (not all(isinstance(v, str) and v for v in target_context.values()) or
            target_context["stage"] != "preactivation" or
            target_context["image_identity_kind"] not in ("docker-id", "config-digest")):
        return None
    policy = release_set.get("qualification_policy_digest")
    registry = release_set.get("security_contract_registry_digest")
    if not policy or not registry:
        return None
    scope = {
        "schema": SCOPE_SCHEMA, "evidence_type": evidence_type,
        "identity": {k: v for k, v in ident.items() if k != "source_commit_sha"},
        "qualification_policy_digest": policy, "registry_digest": registry,
        "gate_subject": target_context,
        "attestation_policy_digest": expected_policy_digest,
        **{k: lc[k] for k in ("environment_id", "trust_epoch", "revocation_epoch")},
    }
    return {"schema": SCOPE_SCHEMA, "digest": _sha256_json(scope)}


def validate_scoped_attestation(payload: dict, envelope: dict | None, *, release_set: dict, cfg: dict, **kwargs: Any):
    """Exact is always preferred. Scope never rewrites or resigns an attestation."""
    ok, detail = validate_universal_attestation(payload, envelope, **kwargs)
    if ok:
        return ok, detail
    subject = payload.get("subject")
    if not isinstance(subject, dict) or subject.get("release_set_digest") == kwargs.get("expected_release_set_digest"):
        return False, detail
    if kwargs.get("signature_required") is not True or not kwargs.get("expected_issuers"):
        return False, detail
    expected = equivalent_scope(release_set, cfg, kwargs.get("expected_evidence_type", ""), kwargs.get("expected_policy_digest"))
    if expected is None or subject.get("compatibility_scope") != expected:
        return False, detail
    original = subject.get("release_set_digest")
    if not isinstance(original, str) or not original.startswith("sha256:") or len(original) != 71 or any(c not in "0123456789abcdef" for c in original[7:]):
        return False, detail
    issued, expires = parse_time(payload.get("issued_at")), parse_time(payload.get("expires_at"))
    age = kwargs.get("max_age_seconds")
    if not issued or not expires or not isinstance(age, int) or age <= 0:
        return False, detail
    deadline = min(expires, issued + timedelta(seconds=age))
    verified, reused = validate_universal_attestation(payload, envelope, **{**kwargs, "expected_release_set_digest": original})
    if not verified:
        return False, detail
    reused["scope_reuse"] = {"schema": SCOPE_SCHEMA, "baseline_release_set_digest": original,
                             "scope_digest": expected["digest"], "evidence_type": kwargs["expected_evidence_type"],
                             "valid_until": deadline.isoformat()}
    return True, reused


def qualification_record(cfg: dict, results: list[dict]) -> dict:
    """The signed final verdict records whether scope reuse occurred."""
    lc = cfg.get("qualification_lifecycle") or {}
    mode = lc.get("mode", "standard") if isinstance(lc, dict) else "invalid"
    reused = []
    for result in results:
        for finding in result.get("findings", []):
            evidence = finding.get("evidence") or {}
            if not isinstance(evidence, dict):
                continue
            if finding.get("id") == "recovery.restore_attestation":
                item = (evidence.get("attestation_verification") or {}).get("scope_reuse")
                if item:
                    reused.append(item)
            if finding.get("id") == "release.security_assurance_contracts":
                reused.extend(evidence.get("scope_reuse", []))
    return {"mode": mode, "reused": reused}
