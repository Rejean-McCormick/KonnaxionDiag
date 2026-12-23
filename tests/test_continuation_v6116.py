"""Real detached signatures; no network or production access."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
import copy
import json

import tempfile
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from diagcore import continuation as c
from diagcore.signing import sign_payload, sign_evidence

def digest(ch):
    return "sha256:" + ch * 64

def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")

def pair(root, name):
    key = Ed25519PrivateKey.generate()
    priv, pub = root/(name+".private"), root/(name+".public")
    priv.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    pub.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return priv, pub

def make_case(tmp_path):
    target=tmp_path/"source"; target.mkdir()
    prev=target/".konnaxiondiag/old/current"; prev.mkdir(parents=True)
    dp, du=pair(tmp_path,"diag"); gp, gu=pair(tmp_path,"gate")
    now=datetime.now(timezone.utc)
    def ago(minutes):return (now-timedelta(minutes=minutes)).isoformat()
    data={"control_dir":".konnaxiondiag/new", "target_repo_root":str(target),
          "release_gate":{"authorization":{"policy_version":c.DEVELOPMENT}},
          "qualification_lifecycle":{"mode":"development"},
          "capsule_manager":{"preactivation_required":True,"instance_id":"prod",
              "preactivation_capsule_id":"signed-candidate","security_gate_trusted_public_keys":[str(gu)]}}
    cfg=SimpleNamespace(data=data,target_root_path=target,control_root_path=target/".konnaxiondiag/new")
    source={"source_commit_sha":"a"*40,"source_tree_digest":"git-sha1:"+"b"*40,"worktree_clean":True}
    identity={"schema":"konnaxiondiag.release-set.identity.v1", "source_commit_sha":source["source_commit_sha"],
       "source_tree_digest":source["source_tree_digest"],"capsule_digest":digest("c"),
       "capsule_digests":[digest("c")],"image_digests":[digest("d")],"policy_bundle_digest":digest("e")}
    measured=c._sha256_json(identity)
    gp_payload={"schema":"kx.offline-preactivation-gate.v1","status":"PASS","issued_at":ago(40),"expires_at":ago(25),
               "subject":{"instance_id":"prod","capsule_id":"signed-candidate","stage":"preactivation","release_identity":identity}}
    gate={"id":"capsule.security_gate.evidence","verdict":"PASS","evidence":{
        "preactivation_payload":gp_payload,"preactivation_signature":sign_evidence(gp_payload,gp,purpose=c.CAPSULE_GATE_PURPOSE),
        "preactivation_validation":{"valid":True}}}
    levels=["N00","N01","S09","S14"]
    run={"run_id":"original","campaign":"release-all","target_repo_root":str(target),"expected_levels":levels,"started_at":ago(60)}
    def row(lid,start,end,verdict,findings=None):
        return {"run_id":run["run_id"],"target_repo_root":str(target),"level_id":lid,
                "started_at":ago(start),"ended_at":ago(end),"verdict":verdict,"findings":findings or []}
    results=[row("N00",59,55,"PASS"),row("N01",55,51,"PASS"),row("S09",41,39,"PASS",[gate]),row("S14",10,9,"FAIL")]
    old=copy.deepcopy(data);old["control_dir"]=".konnaxiondiag/old"
    rs={"source":source,"identity":dict(identity,capsule_digest=None,capsule_digests=[],image_digests=[]),
        "complete":False,"problems":sorted(c.EXPIRED_PROBLEMS),"capsule_subjects":[],
        "qualification_policy_digest":c._effective_policy_digest(old)}
    verdict={"schema":"konnaxiondiag.release-verdict.v5",**run,"verdict":"BLOCKED","created_at":ago(8),
          "authorization":{"policy_version":c.DEVELOPMENT},"functional":{"clean":True,"warning_levels":[]},
          "security":{"blocking_levels":["S14"]},"target_protection":{"verdict":"PASS"},
          "subject_binding":{"valid":False},"release_set":rs}
    def save():
        rs["security_evidence_set_digest"]=c._sha256_json(results[:-1])
        verdict["security"]["security_evidence_set_digest"]=rs["security_evidence_set_digest"]
        write(prev/"run.json",run);write(prev/"summary.json",dict(run,verdict="BLOCKED",target_protection=None))
        write(prev/"release-set.json",rs)
        write(prev/"release-verdict.json",verdict);write(prev/"release-verdict.sig",sign_payload(verdict,dp))
        for r in results:write(prev/"levels"/r["level_id"]/"result.json",r)
    save()
    return SimpleNamespace(cfg=cfg,prev=prev,du=du,dp=dp,gp=gp,now=now,measured=measured,levels=levels,
                           results=results,source=source,rs=rs,verdict=verdict,gate=gate,save=save)

def load(x, **kw):
    return c.load_expired_release_continuation(x.cfg,x.prev,x.du,kw.pop("measured",x.measured),x.levels,now=kw.pop("now",x.now))

class TestContinuation(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.case=make_case(Path(tmp.name))
        stub=patch.object(c,"git_identity",lambda root:copy.deepcopy(self.case.source))
        stub.start()
        self.addCleanup(stub.stop)

    def test_exact_signed_observations_can_continue(self):
        case=self.case
        run, retained, lineage=load(case)
        assert run["run_id"]=="original"
        assert list(retained)==["N00","N01"]
        assert retained["N01"]==case.results[1]
        assert lineage["retained_levels"]["N01"]==c._sha256_json(case.results[1])
        assert lineage["reexecuted_levels"]==["S09","S14"]

    def test_changed_observation_cannot_continue(self):
        case=self.case
        write(case.prev/"levels/N01/result.json",dict(case.results[1],findings=[{"id":"modified"}]))
        with self.assertRaisesRegex(ValueError,"signed digest"):load(case)

    def test_wrong_report_signature(self):
        case=self.case
        write(case.prev/"release-verdict.sig",{})
        with self.assertRaisesRegex(ValueError,"signature invalid"):load(case)

    def test_changed_source(self):
        case=self.case
        case.source["worktree_clean"]=False
        with self.assertRaisesRegex(ValueError,"source identity"):load(case)

    def test_changed_policy(self):
        case=self.case
        case.cfg.data["execution"]={"allow_target_mutation":True}
        with self.assertRaisesRegex(ValueError,"configuration changed"):load(case)

    def test_different_candidate(self):
        case=self.case
        with self.assertRaisesRegex(ValueError,"independently measured"):load(case,measured=digest("f"))

    def test_expired_continuation(self):
        case=self.case
        with self.assertRaisesRegex(ValueError,"campaign too old"):load(case,now=case.now+timedelta(hours=24))

    def test_non_expiration_failure(self):
        case=self.case
        p=case.gate["evidence"]["preactivation_payload"]
        p["expires_at"]=(case.now+timedelta(minutes=15)).isoformat()
        case.gate["evidence"]["preactivation_signature"]=sign_evidence(p,case.gp,purpose=c.CAPSULE_GATE_PURPOSE)
        # S09/S14 are less than 15 minutes apart, so this is not the expired proof incident.
        t=case.now-timedelta(minutes=12)
        p["issued_at"]=t.isoformat()
        case.results[2]["started_at"]=(t-timedelta(seconds=1)).isoformat()
        case.results[2]["ended_at"]=(t+timedelta(seconds=1)).isoformat()
        case.gate["evidence"]["preactivation_signature"]=sign_evidence(p,case.gp,purpose=c.CAPSULE_GATE_PURPOSE)
        case.save()
        with self.assertRaisesRegex(ValueError,"expiration"):load(case)

    def test_non_development_cannot_continue(self):
        case=self.case
        case.cfg.data["qualification_lifecycle"]["mode"]="standard"
        with self.assertRaisesRegex(ValueError,"DEVELOPMENT"):load(case)

    def test_non_s14_failure_cannot_continue(self):
        case=self.case
        case.results[1]["verdict"]="FAIL";case.save()
        with self.assertRaisesRegex(ValueError,"functional or security blocker"):load(case)

class TestNativeRefresh(unittest.TestCase):
    def setUp(self):
        from diagcore.runner import refresh_s09_for_final_gate
        self.refresh=refresh_s09_for_final_gate
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.current=self.root/"current"
        self.out=self.current/"levels/S09/result.json"
        self.original={"level_id":"S09","run_id":"original","verdict":"PASS","issued_at":"original"}
        write(self.out,self.original)
        write(self.current/"run.json",{"run_id":"original","expected_levels":["N00","S09","S14"]})
        self.cfg=SimpleNamespace(diagnostics_root_path=self.root,target_root_path=self.root)
        self.results={"N00":{"verdict":"PASS"},"S09":self.original}

    def test_replaces_only_s09_with_real_worker_output(self):
        fresh=dict(self.original,issued_at="fresh")
        def worker(cmd, **kw):
            self.assertIn("S09",cmd)
            self.assertNotIn("KDIAG_RELEASE_SIGNING_KEY",kw["env"])
            self.assertFalse(self.out.exists())
            write(self.out,fresh)
            return SimpleNamespace(returncode=0)
        with patch("diagcore.runner.subprocess.run", side_effect=worker):
            self.refresh(self.cfg,self.current,self.results)
        self.assertEqual(self.results["S09"],fresh)
        self.assertEqual(self.results["N00"],{"verdict":"PASS"})
        history=list((self.current/"refresh-history").glob("S09-*.json"))
        self.assertEqual(len(history),1)
        self.assertEqual(json.loads(history[0].read_text()),self.original)

    def test_failed_worker_does_not_reuse_previous_pass(self):
        with patch("diagcore.runner.subprocess.run",return_value=SimpleNamespace(returncode=1)):
            with self.assertRaisesRegex(RuntimeError,"worker failed"):
                self.refresh(self.cfg,self.current,self.results)
        self.assertFalse(self.out.exists())

    def test_refreshed_fail_is_not_admitted(self):
        def worker(*args, **kwargs):
            write(self.out,dict(self.original,verdict="FAIL"))
            return SimpleNamespace(returncode=0)
        with patch("diagcore.runner.subprocess.run",side_effect=worker):
            with self.assertRaisesRegex(RuntimeError,"not PASS"):
                self.refresh(self.cfg,self.current,self.results)
        self.assertEqual(json.loads(self.out.read_text())["verdict"],"FAIL")
