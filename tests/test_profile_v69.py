"""Real Ed25519 unit fixtures; no host effects or production evidence."""
import json
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime,timedelta,timezone
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from assurance import profile_v69 as v
from assurance.pep import verify_activation_admission
from assurance.reinforced import verify_reinforced_authorization
from assurance.release_set import _sha256_json
from assurance.attestation import attestation_purpose
from diagcore.signing import sign_payload,sign_evidence
from diagcore.contracts import evaluate_security_contracts
from diagcore.release_gate import build_final_release_verdict

ROOT = Path(__file__).resolve().parents[1]
DG=lambda c: "sha256:"+c*64


class ProfileV69(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.priv=self.root/"private.pem";self.pub=self.root/"public.pem"
        key=Ed25519PrivateKey.generate()
        self.priv.write_bytes(key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
        self.pub.write_bytes(key.public_key().public_bytes(ser.Encoding.PEM,ser.PublicFormat.SubjectPublicKeyInfo))
        ident={"schema":"konnaxiondiag.release-set.identity.v1","source_commit_sha":"a"*40,"source_tree_digest":"git-sha1:"+"b"*40,
               "capsule_digest":DG("c"),"capsule_digests":[DG("c")],"image_digests":[DG("d")],
               "runtime_pack_digest":DG("e"),"policy_bundle_digest":DG("f"),"infra_manifest_digest":DG("0"),"sbom_digest":DG("1"),"provenance_digest":DG("2")}
        self.rs={"schema":"konnaxiondiag.release-set.v1","identity":ident,"release_set_digest":_sha256_json(ident),
                 "complete":True,"problems":[],"required_components":["source","capsule","images","runtime_pack","policy_bundle","infra_manifest","sbom","provenance"],
                 "qualification_policy_digest":DG("3"),"security_contract_registry_digest":_sha256_json(json.loads((ROOT/"security_contracts.json").read_text(encoding="utf-8"))),
                 "security_evidence_set_digest":DG("5")}
        self.now=datetime.now(timezone.utc)
        self.cfg=json.loads((ROOT/"kdiag.config.json").read_text(encoding="utf-8"))
        self.cfg.update(_tool_root=str(ROOT),_target_root=str(self.root))
        self.cfg["capsule_manager"].update(enabled=True,preactivation_required=True)
        self.cfg["release_gate"]["authorization"]["policy_version"]=v.STANDARD
        self.cfg["release_gate"]["signing"]["private_key_file"]=str(self.priv)
        self.cfg["qualification_lifecycle"]={"mode":"standard"}

    def verdict(self,policy=v.STANDARD):
        scope=v.ledger(policy,[{"id":cid,"valid":True} for cid in v.required_ids(policy)],self.rs)
        return {"schema":"konnaxiondiag.release-verdict.v5","campaign":"release-all","run_id":"fixture","verdict":"PASS",
                "authorization":{"schema":"konnaxiondiag.release-authorization.v1","subject":self.rs["release_set_digest"],"verdict":"PASS","policy_version":policy,"issued_at":(self.now-timedelta(seconds=1)).isoformat(),"expires_at":(self.now+timedelta(minutes=5)).isoformat(),"run_id":"fixture","nonce":"fixture"},
                "release_set":deepcopy(self.rs),"subject_binding":{"required":True,"valid":True,"release_set_digest":self.rs["release_set_digest"]},
                "security":{"clean":True,"s14_verdict":"PASS"},"functional":{"clean":True},"target_protection":{"verdict":"PASS"},
                "signature":{"status":"SIGNED"},"consumer_contract":{"caller_may_disable_gate":False},
                "qualification_lifecycle":{"mode":v.mode(policy),"reused":[]},"qualification_scope":scope}

    def pep(self,doc,policy=v.STANDARD):
        return verify_activation_admission(doc,sign_payload(doc,self.priv),trusted_public_keys=[self.pub],
                   active_release_set=self.rs,measured_release_set_digest=self.rs["release_set_digest"],expected_policy_version=policy)

    def test_standard_and_full_real_signatures(self):
        doc=self.verdict()
        self.assertTrue(self.pep(doc)[0],self.pep(doc)[1])
        self.assertEqual(len(doc["qualification_scope"]["deferred_not_qualified_ids"]),36)
        self.assertFalse(verify_reinforced_authorization(doc)[0])
        full=self.verdict(v.REINFORCED)
        self.assertTrue(self.pep(full,v.REINFORCED)[0])
        self.assertTrue(verify_reinforced_authorization(full)[0])
        self.assertFalse(self.pep(doc,v.REINFORCED)[0])

    def test_signed_weak_scope_denied(self):
        for field,value in (("required_ids",[]),("verified_ids",[]),("deferred_not_qualified_ids",[]),
                            ("failed_ids",["SEC-02"]),("registry_digest",DG("9")),
                            ("release_set_digest",DG("7")),("verified_ids",[{}])):
            doc=self.verdict();doc["qualification_scope"][field]=value
            self.assertFalse(self.pep(doc)[0],field)
        for field,value in (("qualification_scope",None),("campaign","security-only"),
                            ("qualification_lifecycle",{"mode":"standard","reused":[{}]})):
            doc=self.verdict();doc[field]=value
            self.assertFalse(self.pep(doc)[0],field)

    def test_config_scope_cannot_be_shrunk(self):
        v.validate_config(self.cfg)
        for section,field,value in (
            ("security_assurance","required_contracts",[]),("security_assurance","signature_required",False),
            ("recovery","require_restore_drill_for_release",False),("recovery","required_subject_fields",[]),
            ("recovery","allow_legacy_restore_attestation",True),("capsule_manager","required_gate_checks",[])):
            cfg=deepcopy(self.cfg);cfg[section][field]=value
            with self.assertRaises(ValueError):v.validate_config(cfg)

    def evidence(self,cid,status="PASS"):
        sec=self.cfg["security_assurance"]
        e=self.root/sec["evidence_dir"];e.mkdir(parents=True,exist_ok=True)
        sec["trusted_public_keys_by_contract"][cid]=[str(self.pub)]
        sec["trusted_issuers_by_contract"][cid]=["fixture-authority"]
        typ="security.contract."+cid
        obj={"schema":"konnaxiondiag.attestation.v1","evidence_type":typ,"issuer":"fixture-authority","status":status,
             "subject":{"release_set_digest":self.rs["release_set_digest"]},"policy_digest":DG("a"),"evidence_digest":DG("b"),
             "nonce":"fixture-"+cid,"issued_at":(self.now-timedelta(seconds=1)).isoformat(),"expires_at":(self.now+timedelta(minutes=5)).isoformat(),
             "statement":{"contract_id":cid}}
        (e/(cid+".json")).write_text(json.dumps(obj),encoding="utf-8")
        (e/(cid+".json.sig")).write_text(json.dumps(sign_evidence(obj,self.priv,purpose=attestation_purpose(typ))),encoding="utf-8")

    def evaluate(self):
        findings=[{"id":i,"verdict":"PASS"} for i in ("supply_chain.container_images.immutable","capsule.security_gate.evidence","recovery.restore_attestation")]
        return evaluate_security_contracts(cfg=self.cfg,results=[{"findings":findings}],release_set=self.rs,subject_ok=True)

    def test_required_contracts_and_known_failed_audit(self):
        for cid in v.CRITICAL:self.evidence(cid)
        ok,detail=self.evaluate()
        self.assertTrue(ok,detail)
        self.assertEqual(set(detail["qualification_scope"]["deferred_not_qualified_ids"]),v.ALL-v.required_ids(v.STANDARD))
        self.evidence("SEC-02","FAIL")
        ok,detail=self.evaluate()
        self.assertFalse(ok)
        self.assertIn("SEC-02",detail["qualification_scope"]["failed_ids"])

    def test_missing_critical_and_missing_native_fail(self):
        ok,detail=self.evaluate()
        self.assertFalse(ok)
        self.assertIn("SEC-01",detail["qualification_scope"]["failed_ids"])
        for cid in v.CRITICAL:self.evidence(cid)
        ok,detail=evaluate_security_contracts(cfg=self.cfg,results=[],release_set=self.rs,subject_ok=True)
        self.assertFalse(ok)
        self.assertIn("SEC-43",detail["qualification_scope"]["failed_ids"])

    def test_producer_requires_observed_scope_not_config_claim(self):
        def produce(results):
            with patch("diagcore.release_gate.build_release_set",return_value=(self.rs,[])):
                return build_final_release_verdict(campaign="release-all",run_id="fixture",target_root=self.root,
                        results=results,cfg=self.cfg,correlation={"verdict":"PASS"},out_dir=self.root)
        s14={"level_id":"S14","verdict":"PASS","findings":[]}
        self.assertEqual(produce([s14])["verdict"],"BLOCKED")
        s14["findings"]=[{"id":"release.security_assurance_contracts","verdict":"PASS",
                          "evidence":{"qualification_scope":self.verdict()["qualification_scope"]}}]
        actual=produce([s14])
        self.assertEqual(actual["verdict"],"PASS",actual)
        self.assertTrue(self.pep(actual)[0],self.pep(actual)[1])
