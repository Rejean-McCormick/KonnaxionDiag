"""Versioned, fixed admission scope. Deferred audit is never a positive proof."""
STANDARD = "konnaxion-security-policy-v69-standard-compose"
REINFORCED = "konnaxion-security-policy-v69-reinforced"
DEVELOPMENT = "konnaxion-security-policy-v611-development-compose"
POLICIES = (STANDARD, REINFORCED, DEVELOPMENT)
ALL = frozenset(f"SEC-{n:02d}" for n in range(1, 54))
NATIVE = frozenset(("SEC-29", "SEC-33", "SEC-43"))
# Public, multi-tenant Compose; include authority, privilege, software supply
# chain, fail-closed transitions and agentic execution/human control.
CRITICAL = frozenset(f"SEC-{n:02d}" for n in
                     (1, 6, 7, 8, 10, 18, 20, 23, 26, 27, 32, 42, 47, 51))
SCHEMA = "konnaxiondiag.qualification-scope.v69"


def policy_version(cfg):
    return cfg.get("release_gate", {}).get("authorization", {}).get("policy_version")


def required_ids(policy):
    if policy == DEVELOPMENT:
        return NATIVE
    if policy == STANDARD:
        return NATIVE | CRITICAL
    if policy == REINFORCED:
        return ALL
    raise ValueError("Unknown V6.9 policy")


def mode(policy):
    required_ids(policy)
    return {STANDARD: "standard", REINFORCED: "reinforced", DEVELOPMENT: "development"}[policy]


def validate_registry(registry):
    rows = registry["contracts"]
    ids = [c["id"] for c in rows]
    if len(ids) != len(ALL) or set(ids) != ALL:
        raise ValueError("V6.9 requires the complete 53-contract registry")
    if {c["id"] for c in rows if c.get("verification") == "native"} != NATIVE:
        raise ValueError("V6.9 native validator inventory differs")


def validate_config(cfg):
    policy = policy_version(cfg)
    required_ids(policy)
    sec = cfg.get("security_assurance", {})
    gate = cfg.get("release_gate", {})
    rec = cfg.get("recovery", {})
    cm = cfg.get("capsule_manager", {})
    rs = cfg.get("release_set", {})
    required_true = (sec.get("enabled"), sec.get("signature_required"),
                     gate.get("signing", {}).get("required"), rs.get("required"),
                     rs.get("require_git_identity"), rs.get("require_clean_worktree"),
                     rec.get("require_restore_drill_for_release"),
                     rec.get("restore_attestation_signature_required"),
                     cm.get("enabled"), cm.get("require_for_release"),
                     cm.get("preactivation_required"), cm.get("security_gate_signature_required"))
    if any(v is not True for v in required_true):
        raise ValueError("V6.9 mandatory verification disabled or missing")
    mandatory_gate = {"capsule_signature", "image_checksums", "manifest_schema", "secrets_present",
                      "secrets_not_default", "firewall_enabled", "dangerous_ports_blocked",
                      "postgres_not_public", "redis_not_public", "docker_socket_not_mounted",
                      "no_privileged_containers", "no_host_network", "allowed_images_only",
                      "admin_surface_private", "backup_configured"}
    mandatory_recovery = {"release_set_digest", "backup_digest", "restore_target_identity", "environment_id",
                          "trust_epoch_before", "trust_epoch_after", "revocation_epoch", "audit_anchor"}
    if (not mandatory_gate.issubset(set(cm.get("required_gate_checks", [])))
            or not mandatory_recovery.issubset(set(rec.get("required_subject_fields", [])))
            or cm.get("unknown_is_blocking") is not True
            or cm.get("security_gate_require_instance_binding") is not True
            or cm.get("require_local_agent_bind") is not True
            or rec.get("allow_legacy_restore_attestation") is not False
            or not 0 < float(rec.get("restore_attestation_max_age_hours", 0)) <= 720
            or not 0 < float(sec.get("max_age_seconds", 0)) <= 86400
            or not 0 < float(cm.get("security_gate_max_age_seconds", 0)) <= 900):
        raise ValueError("V6.9 required Gate/recovery checks or maximum ages invalid")
    if (sec.get("required_contracts") != "all" or
            sec.get("allow_global_trust_fallback") is not False or
            sec.get("accept_legacy_attestations") is not False or
            cfg.get("qualification_lifecycle", {}).get("mode") != mode(policy)):
        raise ValueError("V6.9 scope, signature trust or lifecycle configuration invalid")


def plan(policy):
    required = required_ids(policy)
    return {"policy_version": policy, "mode": mode(policy),
            "required_ids": sorted(required), "audit_ids": sorted(ALL - required),
            **({"qualification_level": "development-not-standard"} if policy == DEVELOPMENT else {})}


def ledger(policy, evaluated, release_set):
    required = required_ids(policy)
    verified = {row["id"] for row in evaluated if row["valid"] is True}
    failed = {row["id"] for row in evaluated if row["valid"] is not True}
    return {"schema": SCHEMA, **plan(policy),
            "release_set_digest": release_set.get("release_set_digest"),
            "registry_digest": release_set.get("security_contract_registry_digest"),
            "verified_ids": sorted(verified), "failed_ids": sorted(failed),
            "deferred_not_qualified_ids": sorted(ALL - required - verified - failed)}


def valid_scope(scope, policy, release_set):
    """This runs both producer-side and PEP-side; cannot trust a custom subset."""
    if not isinstance(scope, dict) or not isinstance(release_set, dict) or policy not in POLICIES:
        return False
    if scope.get("schema") != SCHEMA or any(scope.get(k) != v for k, v in plan(policy).items()):
        return False
    for key, rs_key in (("release_set_digest", "release_set_digest"),
                        ("registry_digest", "security_contract_registry_digest")):
        value = scope.get(key)
        if not isinstance(value, str) or len(value) != 71 or not value.startswith("sha256:") or any(c not in "0123456789abcdef" for c in value[7:]) or value != release_set.get(rs_key):
            return False
    verified = scope.get("verified_ids")
    deferred = scope.get("deferred_not_qualified_ids")
    for ids in (verified, deferred):
        if not isinstance(ids, list) or any(not isinstance(i, str) or i not in ALL for i in ids) or ids != sorted(set(ids)):
            return False
    v, d = set(verified), set(deferred)
    return (scope.get("failed_ids") == [] and required_ids(policy) <= v
            and not v & d and v | d == ALL)


def valid_signed_scope(verdict, policy, release_set):
    if not isinstance(verdict, dict):
        return False
    lc = verdict.get("qualification_lifecycle")
    return (verdict.get("campaign") == "release-all" and
            isinstance(lc, dict) and lc.get("mode") == mode(policy) and
            lc.get("reused") == [] and
            valid_scope(verdict.get("qualification_scope"), policy, release_set))
