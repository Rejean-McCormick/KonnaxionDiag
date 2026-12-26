import hashlib,json,tempfile,unittest,zipfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from diagcore.signing import canonical_bytes,sign_payload
from diagcore.evidence_archive import LEVELS,NAMES,archive_campaign

class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name);self.root=self.base/"current";self.root.mkdir()
        self.pub=self.base/"public.pem";self.priv=self.base/"private.pem"
        key=Ed25519PrivateKey.generate()
        self.pub.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
        self.priv.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        common={"campaign":"release-all","run_id":"example","target_repo_root":"isolated"}
        results=[{"level_id":n,"run_id":"example","verdict":"PASS"} for n in LEVELS]
        dig="sha256:"+hashlib.sha256(canonical_bytes(results[:-1])).hexdigest()
        rs={"complete":True,"security_evidence_set_digest":dig,"release_set_digest":"historic"}
        verdict={**common,"verdict":"PASS","release_set":rs,"security":{"security_evidence_set_digest":dig},
                 "authorization":{"expires_at":"2000-01-01T00:00:00Z"}}
        summary={**common,"verdict":"PASS","expected_levels":list(LEVELS),"levels":[{"id":n,"verdict":"PASS"} for n in LEVELS]}
        contents=[{**common,"expected_levels":list(LEVELS)},summary,rs,verdict,sign_payload(verdict,self.priv),*results]
        for name,obj in zip(NAMES,contents):
            p=self.root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(obj))
        (self.root/"unrelated-secret.txt").write_text("not archived")

    def test_expired_historical_archive_is_not_admission(self):
        dst=self.base/"proof.zip"
        receipt=archive_campaign(self.root,dst,[self.pub])
        self.assertEqual(receipt["state"],"ARCHIVED_NOT_ADMITTED")
        self.assertFalse(receipt["admission_checked"])
        with zipfile.ZipFile(dst) as z:
            self.assertEqual(set(z.namelist()),set(NAMES)|{"archive-receipt.json"})
        self.assertTrue((self.root/"unrelated-secret.txt").exists())
        with self.assertRaises(FileExistsError):
            archive_campaign(self.root,dst,[self.pub])

    def test_tampered_result_refused(self):
        p=self.root/"levels/N00/result.json"
        d=json.loads(p.read_text());d["changed"]=True;p.write_text(json.dumps(d))
        with self.assertRaisesRegex(ValueError,"digest mismatch"):
            archive_campaign(self.root,self.base/"proof.zip",[self.pub])
        self.assertFalse((self.base/"proof.zip").exists())

    def test_tampered_verdict_refused(self):
        p=self.root/"release-verdict.json"
        d=json.loads(p.read_text());d["authorization"]["expires_at"]="2099-01-01T00:00:00Z";p.write_text(json.dumps(d))
        with self.assertRaisesRegex(ValueError,"signature"):
            archive_campaign(self.root,self.base/"proof.zip",[self.pub])

if __name__=="__main__":
    unittest.main()
