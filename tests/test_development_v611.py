"""Development scope is explicit and remains subject to the same strict PEP."""
from copy import deepcopy
from unittest.mock import patch
import test_profile_v69 as fixtures
from assurance import profile_v69 as v
from assurance.reinforced import verify_reinforced_authorization
from diagcore.contracts import evaluate_security_contracts
from diagcore.release_gate import build_final_release_verdict

class DevelopmentV611(fixtures.ProfileV69):
    def test_development_real_signed_verdict(self):
        doc=self.verdict(v.DEVELOPMENT)
        self.assertTrue(self.pep(doc,v.DEVELOPMENT)[0])
        self.assertFalse(self.pep(doc,v.STANDARD)[0])
        self.assertFalse(self.pep(doc,v.REINFORCED)[0])
        self.assertFalse(verify_reinforced_authorization(doc)[0])
        self.assertEqual(set(doc["qualification_scope"]["verified_ids"]),v.NATIVE)
        self.assertEqual(len(doc["qualification_scope"]["deferred_not_qualified_ids"]),50)
        self.assertEqual(doc["qualification_scope"]["qualification_level"],"development-not-standard")
        self.assertEqual(len(v.required_ids(v.STANDARD)),17)
        self.assertEqual(len(v.required_ids(v.REINFORCED)),53)

    def test_dev_requires_every_native_and_no_fake_scope(self):
        for field,value in (("verified_ids",["SEC-29","SEC-33"]),
                            ("qualification_level","standard"),
                            ("deferred_not_qualified_ids",[]),("required_ids",[]),
                            ("failed_ids",["SEC-26"])):
            doc=self.verdict(v.DEVELOPMENT)
            doc["qualification_scope"][field]=value
            self.assertFalse(self.pep(doc,v.DEVELOPMENT)[0])
        doc=self.verdict(v.DEVELOPMENT)
        doc["qualification_lifecycle"]["reused"]=[{}]
        self.assertFalse(self.pep(doc,v.DEVELOPMENT)[0])

    def configure_dev(self):
        self.cfg["release_gate"]["authorization"]["policy_version"]=v.DEVELOPMENT
        self.cfg["qualification_lifecycle"]["mode"]="development"

    def test_native_contract_evaluation(self):
        self.configure_dev()
        ok,detail=self.evaluate()
        self.assertTrue(ok,detail)
        self.assertEqual(detail["required_count"],3)
        self.assertEqual(len(detail["qualification_scope"]["deferred_not_qualified_ids"]),50)
        self.evidence("SEC-26","FAIL")
        ok,detail=self.evaluate()
        self.assertFalse(ok)
        self.assertIn("SEC-26",detail["qualification_scope"]["failed_ids"])
        ok,detail=evaluate_security_contracts(cfg=self.cfg,results=[],release_set=self.rs,subject_ok=True)
        self.assertFalse(ok)
        self.assertIn("SEC-43",detail["qualification_scope"]["failed_ids"])

    def test_development_producer_and_pep(self):
        self.configure_dev()
        ok,detail=self.evaluate()
        self.assertTrue(ok)
        s14={"level_id":"S14","verdict":"PASS","findings":[{"id":"release.security_assurance_contracts","verdict":"PASS","evidence":{"qualification_scope":detail["qualification_scope"]}}]}
        with patch("diagcore.release_gate.build_release_set",return_value=(self.rs,[])):
            doc=build_final_release_verdict(campaign="release-all",run_id="fixture",target_root=self.root,results=[s14],cfg=self.cfg,correlation={"verdict":"PASS"},out_dir=self.root)
        self.assertEqual(doc["verdict"],"PASS",doc)
        self.assertTrue(self.pep(doc,v.DEVELOPMENT)[0])
        self.cfg["recovery"]["require_restore_drill_for_release"]=False
        with self.assertRaises(ValueError): v.validate_config(self.cfg)

    def test_exact_signed_recovery_reuse_preserves_freshness(self):
        from datetime import timedelta
        from assurance.lifecycle import validate_scoped_attestation
        from assurance.attestation import attestation_purpose
        from diagcore.signing import sign_evidence
        self.configure_dev()
        typ="recovery.restore-drill"
        original_policy=fixtures.DG("a")
        doc={"schema":"konnaxiondiag.attestation.v1","evidence_type":typ,"issuer":"fixture-owner",
             "status":"PASS","subject":{"release_set_digest":self.rs["release_set_digest"]},
             "policy_digest":original_policy,"evidence_digest":fixtures.DG("b"),
             "nonce":"fixture-recovery","issued_at":(self.now-timedelta(hours=1)).isoformat(),
             "expires_at":(self.now+timedelta(hours=1)).isoformat()}
        sig=sign_evidence(doc,self.priv,purpose=attestation_purpose(typ))
        kw={"release_set":self.rs,"cfg":self.cfg,"public_keys":[self.pub],
            "expected_release_set_digest":self.rs["release_set_digest"],"expected_evidence_type":typ,
            "expected_issuers":["fixture-owner"],"expected_policy_digest":original_policy,
            "max_age_seconds":720*3600,"signature_required":True}
        ok,detail=validate_scoped_attestation(doc,sig,**kw)
        self.assertTrue(ok,detail);self.assertNotIn("scope_reuse",detail)
        self.assertFalse(validate_scoped_attestation(doc,sig,**dict(kw,expected_policy_digest=fixtures.DG("c")))[0])
        self.assertFalse(validate_scoped_attestation(doc,sig,**dict(kw,expected_release_set_digest=fixtures.DG("d")))[0])
        doc["expires_at"]=(self.now-timedelta(minutes=1)).isoformat()
        sig=sign_evidence(doc,self.priv,purpose=attestation_purpose(typ))
        self.assertFalse(validate_scoped_attestation(doc,sig,**kw)[0])
