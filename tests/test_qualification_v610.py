import io
import json
import tarfile
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from cryptography.exceptions import InvalidTag
from assurance import qualification_v610 as q

class QualificationV610(unittest.TestCase):
    def archive(self,extra=None):
        contents={name:name.encode() for name in q.NAMES}
        inv={name:{"sha256":q.digest(data),"size":len(data)} for name,data in contents.items()}
        stream=io.BytesIO()
        with tarfile.open(fileobj=stream,mode="w") as t:
            for name,data in contents.items():
                member=tarfile.TarInfo(name);member.size=len(data)
                t.addfile(member,io.BytesIO(data))
            if extra:
                member=tarfile.TarInfo(extra);member.size=0;t.addfile(member,io.BytesIO())
        return stream.getvalue(),inv
    def test_real_encryption_authentication(self):
        data,inv=self.archive()
        password=b"test passphrase long enough"
        cipher=q.encrypt_backup(data,password,inv)
        self.assertNotIn(data,cipher)
        self.assertEqual(set(q.decrypt_verify(cipher,password,inv)),q.NAMES)
        with self.assertRaises(InvalidTag):q.decrypt_verify(cipher[:-1]+bytes([cipher[-1]^1]),password,inv)
        with self.assertRaises(InvalidTag):q.decrypt_verify(cipher,b"different wrong password",inv)
    def test_tampered_inventory_and_traversal(self):
        data,inv=self.archive("../extra")
        with self.assertRaises(ValueError):q.validate_archive(data,inv)
        data,inv=self.archive();inv["postgres.dump"]["sha256"]="0"*64
        with self.assertRaises(ValueError):q.validate_archive(data,inv)
    def test_real_owner_review_and_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);a=root/"audit.txt";a.write_text("Real fixture artifact: test only")
            release="sha256:"+"1"*64;policy="sha256:"+"2"*64
            review={"schema":"kx.contract-owner-review.v610","contract_id":"SEC-01",
                "release_set_digest":release,"policy_digest":policy,"decision":"PENDING","reviewer":"tester",
                "finding":"Test fixture, not a production attestation or assertion.",
                "reviewed_at":datetime.now(timezone.utc).isoformat(),"artifacts":[{"file":a.name,"sha256":q.file_hash(a)}]}
            def call():
                return q.reviewed_evidence(review,contract="SEC-01",release_digest=release,policy_digest=policy,directory=root)
            with self.assertRaises(ValueError):call()
            review["decision"]="APPROVED_PASS";self.assertEqual(call()["review"],review)
            a.write_text("changed")
            with self.assertRaises(ValueError):call()
            a.write_text("Real fixture artifact: test only")
            review["reviewed_at"]=(datetime.now(timezone.utc)-timedelta(days=2)).isoformat()
            with self.assertRaises(ValueError):call()
    def test_incomplete_drill_never_passes(self):
        with self.assertRaises(ValueError):q.verify_drill({"ok":False},{},{},"candidate",{})
    def test_subject_override_denied(self):
        with self.assertRaises(ValueError):
            q.make_attestation(evidence_type="test",issuer="test",release_digest="sha256:"+"1"*64,
                policy_digest="sha256:"+"2"*64,evidence={},subject={"release_set_digest":"other"},statement={},hours=1)

    def test_inventory_requires_verified_all_members(self):
        from copy import deepcopy
        bid='konnaxion-prod_20261222_143938_pre_update'
        path='/opt/konnaxion/backups/konnaxion-prod/pre_update/'+bid
        rows=[{'path':path+'/'+name,'sha256':q.digest(name.encode()),'expected_sha256':q.digest(name.encode()),'size_bytes':len(name),'exists':True,'checksum_ok':True} for name in sorted(q.NAMES)]
        back={'backup_id':bid,'backup_path':path,'backup_class':'pre_update','instance_id':'konnaxion-prod','verified':True,'verification':{'accepted':True,'status':'PASS','artifacts':rows}}
        self.assertEqual(set(q.receipt_inventory(back)),q.NAMES)
        bad=deepcopy(back);bad['verification']['artifacts'].pop()
        with self.assertRaises(ValueError):q.receipt_inventory(bad)

    def test_drill_requires_all_gates_and_unchanged_production(self):
        data,inv=self.archive();now=datetime.now(timezone.utc);backup={'backup_id':'test-backup'}
        report={'schema':'kx.isolated-drill.v610','ok':True,'cleaned':True,'stopped':True,'production_unchanged':True,'target':'kxqual-0123456789abcdef','capsule_id':'candidate','backup_id':'test-backup','manifest_sha256':inv['backup-manifest.json']['sha256'],'steps':[{'step':s,'status':'PASS'} for s in q.STEPS],'critical_counts_before':{'worlds':1,'migrations':5},'critical_counts_after':{'worlds':1,'migrations':6},'started_at':(now-timedelta(seconds=2)).isoformat(),'completed_at':(now-timedelta(seconds=1)).isoformat()}
        copy={'verified':True,'ciphertext_sha256':'1'*64,'inventory_sha256':q.digest(q.canonical(inv))}
        q.verify_drill(report,backup,inv,'candidate',copy)
        report['production_unchanged']=False
        with self.assertRaises(ValueError):q.verify_drill(report,backup,inv,'candidate',copy)
