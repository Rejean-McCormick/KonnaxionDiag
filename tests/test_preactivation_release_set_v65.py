import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from assurance.preactivation import verify_preactivation
from assurance.release_set import build_release_set
from diagcore.assurance import CAPSULE_GATE_PURPOSE
from diagcore.signing import sign_evidence
from profiles.security.support.capsule_manager import DEFAULT_REQUIRED_GATE_CHECKS

M = "sha256:" + "a"*64
I = "sha256:" + "b"*64


class ConsumerContract(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        priv = Ed25519PrivateKey.generate()
        self.key = self.root / "private.pem"
        self.pub = self.root / "public.pem"
        self.key.write_bytes(priv.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.pub.write_bytes(priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.cfg = {"capsule_manager": {
            "preactivation_required": True,
            "instance_id": "instance", "preactivation_capsule_id": "candidate",
            "preactivation_image_identity_kind": "config-digest",
            "security_gate_trusted_public_keys": [str(self.pub)]},
            "release_set": {"required_components": ["source", "capsule", "images"],
                            "require_clean_worktree": True}}
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.email", "test@example.invalid"], check=True)
        (self.root / ".git" / "info" / "exclude").write_text("*.pem\n")
        (self.root / "README.md").write_text("fixture")
        subprocess.run(["git", "-C", str(self.root), "add", "README.md"], check=True)
        subprocess.run(["git", "-C", str(self.root), "commit", "-qm", "fixture"], check=True)
        draft, _ = build_release_set(target_root=self.root, results=[], cfg=self.cfg)
        identity = draft["identity"]
        identity.update(capsule_digest=M, capsule_digests=[M], image_digests=[I])
        now = datetime.now(timezone.utc)
        self.payload = {
            "schema": "kx.offline-preactivation-gate.v1", "status": "PASS",
            "issued_at": (now-timedelta(seconds=1)).isoformat(),
            "expires_at": (now+timedelta(minutes=10)).isoformat(),
            "results": [{"check": c, "status": "PASS", "blocking": True}
                        for c in DEFAULT_REQUIRED_GATE_CHECKS],
            "subject": {"stage": "preactivation", "instance_id": "instance",
                        "capsule_id": "candidate", "image_identity_kind": "config-digest",
                        "manifest_digest": M, "image_digests": [I],
                        "release_identity": identity},
        }

    def sign(self):
        return sign_evidence(self.payload, self.key, purpose=CAPSULE_GATE_PURPOSE)

    def verify(self, signature):
        return verify_preactivation(self.payload, signature, self.cfg, self.root)[0]

    def results(self, signature, verdict="PASS"):
        return [{"level_id": "S09", "findings": [{
            "id": "capsule.security_gate.evidence", "verdict": verdict,
            "evidence": {"preactivation_payload": self.payload,
                         "preactivation_signature": signature,
                         "subject": self.payload["subject"]}}]}]

    def release(self, results):
        return build_release_set(target_root=self.root, results=results, cfg=self.cfg)

    def test_real_signed_fixture(self):
        sig = self.sign()
        self.assertTrue(self.verify(sig))
        rs, issues = self.release(self.results(sig))
        self.assertTrue(rs["complete"])
        self.assertFalse(issues)

    def test_tampered_signature_subject(self):
        sig = self.sign()
        self.payload["subject"]["capsule_id"] = "other"
        self.assertFalse(self.verify(sig))

    def test_resigned_wrong_candidate(self):
        self.payload["subject"]["capsule_id"] = "other"
        self.assertFalse(self.verify(self.sign()))

    def test_wrong_kind(self):
        self.payload["subject"]["image_identity_kind"] = "docker-id"
        self.assertFalse(self.verify(self.sign()))

    def test_expired(self):
        self.payload["expires_at"] = (datetime.now(timezone.utc)-timedelta(days=1)).isoformat()
        self.assertFalse(self.verify(self.sign()))

    def test_duplicate(self):
        self.payload["results"].append(self.payload["results"][0])
        self.assertFalse(self.verify(self.sign()))

    def test_failed_finding_cannot_supply_subject(self):
        rs, _ = self.release(self.results(self.sign(), "FAIL"))
        self.assertFalse(rs["complete"])
        self.assertIsNone(rs["identity"]["capsule_digest"])

    def test_unsigned_finding_cannot_supply_subject(self):
        rs, _ = self.release(self.results(None))
        self.assertFalse(rs["complete"])
        self.assertFalse(rs["identity"]["image_digests"])

    def test_changed_component_identity_blocks(self):
        self.payload["subject"]["release_identity"]["source_tree_digest"] = "git-sha1:"+"c"*40
        rs, errors = self.release(self.results(self.sign()))
        self.assertFalse(rs["complete"])
        self.assertIn("signed preactivation identity differs from measured ReleaseSet", errors)

    def test_multiple_subjects_block(self):
        results = self.results(self.sign())
        rs, _ = self.release(results + results)
        self.assertFalse(rs["complete"])

    def test_false_pass_aggregate_rejected(self):
        self.payload["results"][0]["status"] = "WARN"
        self.assertFalse(self.verify(self.sign()))


if __name__ == "__main__":
    unittest.main()
