"""Bounded DEVELOPMENT recovery of an interrupted, previously admitted cutover.

This is not an expiry override. Historical authorization is authenticated only
at its issuance instant to establish provenance. The old signed S12 is retained
as an observation of the pre-cutover endpoint; forbidden ports/DNS are measured
again now and a new S12 is required after the native activation. Other security
levels are freshly measured. Standard/reinforced cannot enter this path.
"""
from __future__ import annotations
import copy
from datetime import datetime,timedelta,timezone
from pathlib import Path

from assurance.profile_v69 import DEVELOPMENT
from assurance.pep import verify_activation_admission
from assurance.release_set import _effective_policy_digest,_sha256_json,git_identity
from .continuation import _require,_time,_file,MAX_CAMPAIGN_HOURS
from .utils import read_json

SCHEMA="konnaxiondiag.interrupted-cutover-continuation.v1"
PROJECT="konnaxion-konnaxion-prod"
INSTANCE="konnaxion-prod"
SURVIVOR="/kx-konnaxion-prod-postgres"
SERVICES={"postgres","redis","traefik","django-api","frontend-next","media-nginx","celeryworker","celerybeat"}

def expected_partial(rows):
    _require(isinstance(rows,list) and all(isinstance(r,list) and len(r)==3 for r in rows)
             and len({r[0] for r in rows})==len(rows),"invalid original inventory")
    app=[r for r in rows if r[2]==PROJECT]
    _require({r[0] for r in app}=={"/kx-konnaxion-prod-"+s for s in SERVICES},
             "original project inventory not the exact eight services")
    return sorted(r for r in rows if r[2]!=PROJECT or r[0]==SURVIVOR)

def _one_pass(result,fid):
    matches=[f for f in result.get("findings",[]) if f.get("id")==fid and f.get("verdict")=="PASS"]
    _require(len(matches)==1,"prior measurement missing: "+fid)
    return matches[0]["evidence"]

def measure_external(ext,s12):
    from profiles.security.support.external import resolve_host, probe_port
    host=ext.get("host")
    prev=_one_pass(s12,"external.dns.resolve")
    _require(ext.get("enabled") is True and host==prev.get("host") and bool(prev.get("addresses")),
             "external host changed")
    _require(set(resolve_host(host))==set(prev["addresses"]), "external DNS changed")
    _one_pass(s12,"external.forbidden_ports.closed")
    _one_pass(s12,"external.required_ports.open")
    for fid in ("external.tls.certificate","external.tls.protocol","external.http.redirect_https",
                "external.https.response","external.headers.hsts","external.django.debug_page"):
        # Evidence may legitimately be absent for some PASS findings. Only
        # require the unique PASS finding, not the presence of an evidence value.
        _require(sum(f.get("id")==fid and f.get("verdict")=="PASS" for f in s12["findings"])==1,
                 "prior TLS/HTTP measurement missing: "+fid)
    certificate=_one_pass(s12,"external.tls.certificate")
    _require(_time(certificate["expires_at"])>datetime.now(timezone.utc)+timedelta(minutes=15),"prior TLS certificate is expiring or expired")
    required=set(map(int,ext.get("required_open_ports",[])))
    administrative=set(map(int,ext.get("administrative_ports",[])))
    forbidden=set(map(int,ext.get("forbidden_ports",[])))
    _require(bool(forbidden) and set([80,443])<=required and not forbidden&(required|administrative),
             "external port scope incomplete")
    probes={}
    for port in sorted(required|administrative|forbidden):
        per_address={}
        for ip in sorted(prev["addresses"]):
            ok,err=probe_port(ip,port,float(ext.get("timeout_seconds",3)))
            per_address[ip]={"open":bool(ok),"error":err}
        probes[str(port)]={"open":any(row["open"] for row in per_address.values()),"addresses":per_address}
    _require(not any(probes[str(p)]["open"] for p in forbidden),"forbidden external port open")
    # Missing web ports are actual outage observations, NOT PASS. The actual
    # SSH route (which may differ from public DNS) is verified separately.
    return {"measured_at":datetime.now(timezone.utc).isoformat(),"host":host,
            "addresses":sorted(prev["addresses"]),"probes":probes,
            "missing_required":[p for p in sorted(required) if not probes[str(p)]["open"]],
            "full_tls_http_status":"RETAINED_PRE_CUTOVER_PENDING_POST_START"}

def load_cutover_continuation(cfg,previous,public_key,measured_digest,expected,context,*,now=None):
    now=now or datetime.now(timezone.utc)
    target=cfg.target_root_path.resolve(); previous=Path(previous).resolve(strict=True)
    _require(previous.name=="current" and previous.is_relative_to(target/".konnaxiondiag")
             and previous!=cfg.control_root_path/"current","not a separate original campaign")
    data=cfg.data; old=copy.deepcopy(context["original_config"])
    gate=data.get("release_gate",{}); cm=data.get("capsule_manager",{})
    _require(gate.get("authorization",{}).get("policy_version")==DEVELOPMENT
             and data.get("qualification_lifecycle",{}).get("mode")=="development"
             and cm.get("preactivation_required") is True and cm.get("instance_id")==INSTANCE
             and context.get("owner_approved") is True,
             "explicit interrupted DEVELOPMENT recovery required")
    verdict=read_json(_file(previous,"release-verdict.json")); signature=read_json(_file(previous,"release-verdict.sig"))
    rs=read_json(_file(previous,"release-set.json")); summary=read_json(_file(previous,"summary.json"))
    record=read_json(_file(previous,"run.json")); auth=verdict["authorization"]; run_id=verdict["run_id"]
    issued,expires=_time(auth["issued_at"]),_time(auth["expires_at"]); start=_time(record["started_at"])
    deadline=start+timedelta(hours=MAX_CAMPAIGN_HOURS)
    _require(start<=issued<expires<=now<deadline,"prior admission not expired or original campaign too old")
    _require(rs==verdict["release_set"] and rs["release_set_digest"]==measured_digest,"original release subject differs")
    # Historical verification only, never used for an activation decision.
    ok,_=verify_activation_admission(verdict,signature,trusted_public_keys=[Path(public_key)],
          active_release_set=rs,measured_release_set_digest=measured_digest,
          expected_policy_version=DEVELOPMENT,now=issued)
    _require(ok,"original signed admission invalid at issuance")
    _require(summary.get("verdict")=="PASS" and summary.get("target_protection") is None
             and all(x.get("run_id")==run_id and x.get("campaign")=="release-all"
                 and Path(x.get("target_repo_root","")).resolve()==target for x in (record,summary,verdict))
             and record.get("started_at")==summary.get("started_at")
             and record.get("expected_levels")==summary.get("expected_levels")==expected,
             "original campaign manifest differs")
    _require(old.get("control_dir")==previous.parent.relative_to(target).as_posix()
             and _effective_policy_digest(old)==rs["qualification_policy_digest"],"original configuration differs from signature")
    _require(git_identity(target)==rs["source"] and rs["source"].get("worktree_clean") is True,"source changed")
    partial=expected_partial(old["remote"]["docker"]["exact_running_containers"])
    _require(sorted(context["running"])==partial,"running inventory differs from expected interrupted cutover")
    # Only control directory, exact subset of running containers and TTL may change.
    old["control_dir"]=data["control_dir"]; old["remote"]["docker"]["exact_running_containers"]=partial
    old["release_gate"]["authorization"]["ttl_seconds"]=data["release_gate"]["authorization"]["ttl_seconds"]
    _require(old==data and data["remote"]["docker"].get("strict_container_allowlist") is True
             and 0<int(data["release_gate"]["authorization"]["ttl_seconds"])<=900,"unrelated configuration change")
    by_id={}
    for lid in expected:
        r=read_json(_file(previous,Path("levels")/lid/"result.json"))
        _require(r.get("level_id")==lid and r.get("run_id")==run_id and Path(r["target_repo_root"]).resolve()==target
                 and start-timedelta(seconds=1)<=_time(r["started_at"])<=_time(r["ended_at"])<=issued,
                 "original result provenance differs: "+lid)
        _require(r.get("verdict") in ({"PASS"} if lid.startswith("N") or lid in ("S12","S14") else {"PASS","WARN"}),
                 "original level not qualified: "+lid)
        by_id[lid]=r
    _require(_sha256_json([by_id[lid] for lid in expected if lid!="S14"])==rs["security_evidence_set_digest"]
             ==verdict["security"]["security_evidence_set_digest"],"original signed observations changed")
    external=measure_external(data["external"],by_id["S12"])
    retained={lid:by_id[lid] for lid in expected if lid.startswith("N") or lid=="S12"}
    return record,retained,{"schema":SCHEMA,"original_run_id":run_id,"previous_verdict_digest":_sha256_json(verdict),
          "previous_signed_at":verdict["created_at"],"measured_release_set_digest":measured_digest,
          "valid_until":deadline.isoformat(),"retained_levels":{lid:_sha256_json(r) for lid,r in retained.items()},
          "reexecuted_levels":[lid for lid in expected if lid not in retained],"expected_partial_inventory":partial,
          "current_external_observations":external,"post_activation_s12_required":True}


def bound_authorization(authorization, continuation, policy, release_set_digest, issued):
    """Limit a NEW authorization, never revive an old one."""
    try:
        deadline=_time(continuation["valid_until"])
        end=_time(authorization["expires_at"])
    except (ValueError,TypeError,KeyError):
        return False
    if (policy!=DEVELOPMENT or deadline<=issued or end<=issued
            or continuation.get("measured_release_set_digest")!=release_set_digest
            or continuation.get("post_activation_s12_required") is not True):
        return False
    authorization["expires_at"]=min(end,deadline,issued+timedelta(minutes=15)).isoformat()
    return True
