import json
import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timezone
from assurance import qualification_v610 as q


class ResumeQualificationTests(unittest.TestCase):
    def test_reuse_exact_ciphertext_and_inventory_without_password(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"backup.kxbackup"
            p.write_bytes(b"fixture ciphertext")
            inv={"backup-manifest.json":{"sha256":"b"*64,"size":10}}
            backup={"backup_id":"exact"}
            side=p.with_suffix(".inventory.json")
            side.write_text(json.dumps({"schema":"kx.offsite-inventory.v610","backup_id":"exact",
                "inventory":inv,"ciphertext_sha256":q.file_hash(p)}),encoding="utf-8")
            rec={"schema":"kx.offsite-recovery.v610","verified":True,"backup_id":"exact",
                 "file":str(p),"inventory_file":str(side),"ciphertext_sha256":q.file_hash(p),
                 "inventory_sha256":q.digest(q.canonical(inv)),"verified_at":"fixture-original"}
            def verify(r=rec):
                return q.reuse_verified_offsite(r,backup,inv,p,
                    expected_ciphertext=rec["ciphertext_sha256"],expected_inventory=rec["inventory_sha256"],
                    expected_verified_at="fixture-original")
            self.assertEqual(verify(),rec)
            with self.assertRaises(ValueError):verify({**rec,"verified":False})
            with self.assertRaises(ValueError):verify({**rec,"verified_at":"new"})
            p.write_bytes(b"different")
            with self.assertRaises(ValueError):verify()

    def test_collection_actual_junit_not_attestation(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"manager.xml"
            p.write_text('<testsuites><testsuite tests="1"><testcase classname="test_admission" name="test_denied"/></testsuite></testsuites>')
            rc={"tests":{"manager":{"junitxml":str(p),"sha256":q.file_hash(p),"tests":1}},
                "heads":{"manager":"a"*40}}
            facts={"release_set_digest":"sha256:"+"a"*64,"policy_digest":"sha256:"+"b"*64}
            rows={"SEC-42":{"name":"Fail closed","authority_group":"authorization","primary_failure_prevented":"bad transition"}}
            out=q.collect_review_material(rows,["SEC-42"],rc,facts,{})
            self.assertEqual(out["status"],"COLLECTION_ONLY_NOT_ATTESTATION")
            self.assertEqual(out["contracts"][0]["decision"],"NOT_ASSESSED")
            self.assertEqual(out["contracts"][0]["related_passed_tests"]["manager"],["test_admission::test_denied"])
            self.assertNotIn("signature",out)
            p.write_text("<testsuites/>")
            with self.assertRaises(ValueError):q.collect_review_material(rows,["SEC-42"],rc,facts,{})

    def test_collection_cannot_be_sole_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"technical-audit-v6101.json";p.write_text("{}")
            release="sha256:"+"a"*64; policy="sha256:"+"b"*64
            review={"schema":"kx.contract-owner-review.v610","contract_id":"SEC-42","release_set_digest":release,
                "policy_digest":policy,"decision":"APPROVED_PASS","reviewer":"owner",
                "reviewed_at":datetime.now(timezone.utc).isoformat(),
                "finding":"A fixture with a lengthy finding does not make a collection into evidence.",
                "artifacts":[{"file":p.name,"sha256":q.file_hash(p)}]}
            with self.assertRaises(ValueError):q.reviewed_evidence(review,contract="SEC-42",
                   release_digest=release,policy_digest=policy,directory=d)
