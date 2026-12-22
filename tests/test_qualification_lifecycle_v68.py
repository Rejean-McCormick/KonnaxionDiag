"""Actual Ed25519 signing/verifying; no mocked PASS or live VPS."""
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime,timedelta,timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from assurance.lifecycle import equivalent_scope, validate_scoped_attestation, POLICY_VERSION, qualification_record
from assurance.attestation import attestation_purpose
from assurance.release_set import _sha256_json
from assurance.pep import verify_activation_admission
from assurance.reinforced import verify_reinforced_authorization
from diagcore.signing import sign_evidence, sign_payload

DG=lambda c: "sha256:"+c*64

class QualificationLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        k=Ed25519PrivateKey.generate()
        self.priv=Path(self.tmp.name)/"private"; self.pub=Path(self.tmp.name)/"public"
        self.priv.write_bytes(k.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
        self.pub.write_bytes(k.public_key().public_bytes(ser.Encoding.PEM,ser.PublicFormat.SubjectPublicKeyInfo))
        self.now=datetime.now(timezone.utc)
        self.typ="recovery.restore-drill"
        self.cfg={"capsule_manager":{"preactivation_required":True},"release_gate":{"authorization":{"policy_version":POLICY_VERSION}},
                  "qualification_lifecycle":{"enabled":True,"mode":"standard","reusable_evidence_types":[self.typ],
                    "environment_id":"isolated-fixture","trust_epoch":"one","revocation_epoch":"one"}}
        self.ident={"schema":"konnaxiondiag.release-set.identity.v1","source_commit_sha":"a"*40,"source_tree_digest":"git-sha1:"+"b"*40,
                    "capsule_digest":DG("c"),"capsule_digests":[DG("c")],"image_digests":[DG("d")],
                    "runtime_pack_digest":DG("e"),"policy_bundle_digest":DG("f"),"infra_manifest_digest":DG("0"),
                    "sbom_digest":DG("1"),"provenance_digest":DG("2")}
        self.release=self.make_release(self.ident)
        baseline=deepcopy(self.ident); baseline["source_commit_sha"]="9"*40
        self.payload={"schema":"konnaxiondiag.attestation.v1","evidence_type":self.typ,"issuer":"recovery-fixture","status":"PASS",
                      "subject":{"release_set_digest":_sha256_json(baseline),"compatibility_scope":equivalent_scope(self.release,self.cfg,self.typ,DG("8"))},
                      "policy_digest":DG("8"),"evidence_digest":DG("7"),"nonce":"fixture",
                      "issued_at":(self.now-timedelta(minutes=1)).isoformat(),"expires_at":(self.now+timedelta(minutes=10)).isoformat()}
        self.kw={"public_keys":[self.pub],"expected_release_set_digest":self.release["release_set_digest"],"expected_evidence_type":self.typ,
                 "expected_issuers":["recovery-fixture"],"expected_policy_digest":DG("8"),"max_age_seconds":3600,"signature_required":True}

    def make_release(self,ident):
        return {"schema":"konnaxiondiag.release-set.v1","identity":ident,"release_set_digest":_sha256_json(ident),
                "complete":True,"problems":[],"capsule_subjects":[{"release_identity":deepcopy(ident),"instance_id":"fixture-instance","capsule_id":"fixture-capsule","stage":"preactivation","image_identity_kind":"config-digest"}],
                "required_components":["source","capsule","images","runtime_pack","policy_bundle","infra_manifest","sbom","provenance"],
                "qualification_policy_digest":DG("3"),"security_contract_registry_digest":DG("4"),"security_evidence_set_digest":DG("5")}

    def check(self,payload=None,release=None,cfg=None,**kw):
        p=self.payload if payload is None else payload
        r=self.release if release is None else release
        c=self.cfg if cfg is None else cfg
        env=sign_evidence(p,self.priv,purpose=attestation_purpose(self.typ))
        opts={**self.kw,"expected_release_set_digest":r["release_set_digest"],**kw}
        return validate_scoped_attestation(p,env,release_set=r,cfg=c,**opts)

    def test_equivalent_commit_only_passes_and_records_deadline(self):
        ok,detail=self.check(); self.assertTrue(ok,detail)
        self.assertEqual(detail["scope_reuse"]["valid_until"],self.payload["expires_at"])

    def test_new_images_tree_policy_provenance_require_new_proof(self):
        for k,v in (("image_digests",[DG("a")]),("source_tree_digest","git-sha1:"+"1"*40),
                    ("policy_bundle_digest",DG("a")),("provenance_digest",DG("a"))):
            i=deepcopy(self.ident); i[k]=v
            self.assertFalse(self.check(release=self.make_release(i))[0],k)

    def test_changed_environment_trust_revocation_or_mode_rejected(self):
        for k,v in (("environment_id","other"),("trust_epoch","two"),("revocation_epoch","two"),
                    ("mode","reinforced"),("enabled",False),("reusable_evidence_types",[])):
            cfg=deepcopy(self.cfg); cfg["qualification_lifecycle"][k]=v
            self.assertFalse(self.check(cfg=cfg)[0],k)

    def test_missing_issuer_signature_or_policy_not_accepted(self):
        for args in ({"expected_issuers":[]},{"signature_required":False},{"expected_policy_digest":None},{"public_keys":[]}):
            self.assertFalse(self.check(**args)[0])

    def test_expired_scope_not_accepted(self):
        p=deepcopy(self.payload);p["expires_at"]=(self.now-timedelta(seconds=5)).isoformat()
        self.assertFalse(self.check(payload=p)[0])

    def test_tamper_rejected(self):
        p=deepcopy(self.payload)
        env=sign_evidence(p,self.priv,purpose=attestation_purpose(self.typ))
        p["nonce"]="tampered"
        self.assertFalse(validate_scoped_attestation(p,env,release_set=self.release,cfg=self.cfg,**self.kw)[0])

    def test_exact_proof_still_works_without_scope(self):
        p=deepcopy(self.payload);p["subject"]={"release_set_digest":self.release["release_set_digest"]}
        ok,detail=self.check(payload=p,cfg={})
        self.assertTrue(ok,detail); self.assertNotIn("scope_reuse",detail)

    def test_evidence_deadline_and_reinforced_pep(self):
        digest=self.release["release_set_digest"]
        v={"schema":"konnaxiondiag.release-verdict.v5","campaign":"release-all","run_id":"fixture","verdict":"PASS",
           "authorization":{"schema":"konnaxiondiag.release-authorization.v1","subject":digest,"verdict":"PASS",
              "policy_version":POLICY_VERSION,"issued_at":(self.now-timedelta(seconds=2)).isoformat(),
              "expires_at":(self.now+timedelta(minutes=5)).isoformat(),"run_id":"fixture","nonce":"fixture"},
           "release_set":deepcopy(self.release),"subject_binding":{"required":True,"valid":True,"release_set_digest":digest},
           "security":{"clean":True,"s14_verdict":"PASS"},"functional":{"clean":True},"target_protection":{"verdict":"PASS"},
           "signature":{"status":"SIGNED"},"consumer_contract":{"caller_may_disable_gate":False}}
        def pep():
            return verify_activation_admission(v,sign_payload(v,self.priv),trusted_public_keys=[self.pub],
                active_release_set=self.release,measured_release_set_digest=digest,expected_policy_version=POLICY_VERSION)
        self.assertFalse(pep()[0])
        reuse=self.check()[1]["scope_reuse"]
        v["qualification_lifecycle"]={"mode":"standard","reused":[reuse]}
        self.assertTrue(pep()[0],pep()[1])
        self.assertFalse(verify_reinforced_authorization(v)[0])
        reuse["valid_until"]=(self.now+timedelta(seconds=30)).isoformat()
        self.assertFalse(pep()[0])
        v["qualification_lifecycle"]={"mode":"reinforced","reused":[]}
        self.assertTrue(pep()[0],pep()[1]);self.assertTrue(verify_reinforced_authorization(v)[0])
