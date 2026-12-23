"""Resume only a verified, expired-gate DEVELOPMENT release-all campaign.

An expired authorization is NEVER accepted. The old signature authenticates
the original observations, not a new release authorization. Security levels
are measured again; functional result bytes and timestamps are preserved.
"""
from __future__ import annotations
import copy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re

from assurance.profile_v69 import DEVELOPMENT
from assurance.release_set import _effective_policy_digest, _sha256_json, git_identity
from .assurance import CAPSULE_GATE_PURPOSE, resolve_trusted_public_keys, temporal_attestation_check, verify_signed_attestation
from .signing import verify_payload
from .utils import read_json

MAX_CAMPAIGN_HOURS = 24
EXPIRED_PROBLEMS = {
    "required ReleaseSet component is missing: capsule",
    "required ReleaseSet component is missing: images",
    "exactly one verified preactivation subject is required",
}

def _require(ok, message):
    if not ok:
        raise ValueError("Release continuation refused: " + message)

def _time(value):
    dt = datetime.fromisoformat(str(value).replace("Z","+00:00"))
    _require(dt.tzinfo is not None, "timestamp without timezone")
    return dt

def _file(root, name):
    p = root/name
    _require(p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(root.resolve()),
             "missing or linked evidence " + str(name))
    return p

def load_expired_release_continuation(cfg, previous, public_key, measured_digest, expected, *, now=None):
    now = now or datetime.now(timezone.utc)
    target = cfg.target_root_path.resolve()
    previous = Path(previous).resolve(strict=True)
    _require(previous.name == "current" and previous.is_relative_to(target / ".konnaxiondiag")
             and previous != cfg.control_root_path/"current", "not an isolated previous current")
    data = cfg.data
    version = data.get("release_gate",{}).get("authorization",{}).get("policy_version")
    _require(version == DEVELOPMENT and data.get("qualification_lifecycle",{}).get("mode") == "development",
             "explicit DEVELOPMENT profile required")
    _require(data.get("capsule_manager",{}).get("preactivation_required") is True, "preactivation not required")
    _require(bool(re.fullmatch(r"sha256:[0-9a-f]{64}", measured_digest)), "missing independent measurement")
    verdict = read_json(_file(previous,"release-verdict.json"))
    envelope = read_json(_file(previous,"release-verdict.sig"))
    _require(verify_payload(verdict,envelope,Path(public_key)), "previous report signature invalid")
    summary = read_json(_file(previous,"summary.json"))
    record = read_json(_file(previous,"run.json"))
    run_id = verdict.get("run_id")
    _require(verdict.get("schema")=="konnaxiondiag.release-verdict.v5" and verdict.get("verdict")=="BLOCKED"
             and verdict.get("campaign")=="release-all" and (verdict.get("authorization") or {}).get("policy_version")==version
             and (verdict.get("target_protection") or {}).get("verdict")=="PASS"
             and (verdict.get("functional") or {}).get("clean") is True
             and not (verdict.get("functional") or {}).get("warning_levels")
             and (verdict.get("security") or {}).get("blocking_levels")==["S14"],
             "prior completed release blocked only at S14")
    _require(summary.get("verdict")=="BLOCKED" and summary.get("target_protection") is None
             and all(x.get("run_id")==run_id and x.get("campaign")=="release-all"
                     and Path(x.get("target_repo_root","")).resolve()==target for x in (record,summary))
             and Path(verdict["target_repo_root"]).resolve()==target and
             record.get("expected_levels")==summary.get("expected_levels")==expected,
             "prior run manifest or target differs")
    start, signed = _time(record["started_at"]), _time(verdict["created_at"])
    _require(start<=signed<=now and now-start<=timedelta(hours=MAX_CAMPAIGN_HOURS), "campaign too old")
    _require(summary.get("started_at")==record.get("started_at"), "run start differs")
    rs=verdict["release_set"]
    _require(rs==read_json(_file(previous,"release-set.json"))
             and rs.get("complete") is False and set(rs.get("problems",[]))==EXPIRED_PROBLEMS
             and (verdict.get("subject_binding") or {}).get("valid") is False
             and not rs.get("capsule_subjects"), "failure was not the exact missing expired subject")
    old_cfg=copy.deepcopy(data)
    old_cfg["control_dir"]=previous.parent.relative_to(target).as_posix()
    _require(_effective_policy_digest(old_cfg)==rs.get("qualification_policy_digest"), "original configuration changed")
    source=git_identity(target)
    _require(source.get("worktree_clean") is True and source==rs.get("source"), "source identity changed")
    by_id={}
    for lid in expected:
        r=read_json(_file(previous,Path("levels")/lid/"result.json"))
        _require(r.get("level_id")==lid and r.get("run_id")==run_id
                 and Path(r.get("target_repo_root","")).resolve()==target, "level provenance differs: "+lid)
        _require(start-timedelta(seconds=1)<=_time(r["started_at"])<=_time(r["ended_at"])<=signed,
                 "level timestamps outside original campaign: "+lid)
        _require(r.get("verdict") in ({"PASS"} if lid.startswith("N") else ({"FAIL"} if lid=="S14" else {"PASS","WARN"})),
                 "previous functional or security blocker: "+lid)
        by_id[lid]=r
    old_results=[by_id[lid] for lid in expected if lid!="S14"]
    _require(_sha256_json(old_results)==rs.get("security_evidence_set_digest")
             ==(verdict.get("security") or {}).get("security_evidence_set_digest"), "prior observations differ from signed digest")
    gates=[f for f in by_id["S09"]["findings"] if f.get("id")=="capsule.security_gate.evidence" and f.get("verdict")=="PASS"]
    _require(len(gates)==1,"missing original S09 PASS")
    evidence=gates[0]["evidence"];payload=evidence["preactivation_payload"];signature=evidence["preactivation_signature"]
    _require(payload.get("schema")=="kx.offline-preactivation-gate.v1" and payload.get("status")=="PASS"
             and evidence.get("preactivation_validation",{}).get("valid") is True, "original preactivation invalid")
    subject=payload["subject"];cm=data["capsule_manager"];identity=subject["release_identity"]
    _require(subject.get("instance_id")==cm.get("instance_id") and subject.get("capsule_id")==cm.get("preactivation_capsule_id")
             and subject.get("stage")=="preactivation" and _sha256_json(identity)==measured_digest
             and identity.get("image_digests") and identity.get("capsule_digest")
             and dict(identity,capsule_digest=None,capsule_digests=[],image_digests=[])==rs.get("identity"),
             "prior subject not the independently measured exact candidate")
    keys=resolve_trusted_public_keys(cm.get("security_gate_trusted_public_keys"),base=target)
    ok,_=verify_signed_attestation(payload,signature,purpose=CAPSULE_GATE_PURPOSE,public_keys=keys,signature_required=True)
    max_age=min(900,int(cm.get("security_gate_max_age_seconds",900)))
    initial_ok,_=temporal_attestation_check(payload,max_age_seconds=max_age,now=_time(by_id["S09"]["ended_at"])+timedelta(seconds=1))
    expired_at_s14,detail=temporal_attestation_check(payload,max_age_seconds=max_age,now=_time(by_id["S14"]["started_at"]))
    _require(ok and initial_ok and not expired_at_s14 and _time(payload["expires_at"])<=_time(by_id["S14"]["started_at"])
             and set(detail["problems"]) <= {"attestation is older than the allowed maximum age","attestation has expired"},
             "expiration of a genuine S09 before S14 not established")
    reused={lid:by_id[lid] for lid in expected if lid.startswith("N")}
    return record, reused, {"schema":"konnaxiondiag.campaign-continuation.v1",
          "original_run_id":run_id,"previous_verdict_digest":_sha256_json(verdict),
          "previous_security_evidence_set_digest":rs["security_evidence_set_digest"],
          "previous_signed_at":verdict["created_at"],"measured_release_set_digest":measured_digest,
          "retained_levels":{lid:_sha256_json(r) for lid,r in reused.items()},
          "reexecuted_levels":[lid for lid in expected if not lid.startswith("N")]}
