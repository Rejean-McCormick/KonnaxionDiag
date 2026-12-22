"""Qualification helpers: exact verified backup, encrypted custody, evidence intake.

No production authority is implied by a unit test or a synthetic review file.
This module checks measured artifact bytes and records an explicit owner review.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"KXOFFSITE610\x00"
LIMIT = 64 * 1024 * 1024
NAMES = {"backup-manifest.json", "postgres.dump", "media.tar.zst", "env.tar.zst", "logs.tar.zst"}
HEX = re.compile(r"[0-9a-f]{64}\Z")
GROUPS = {"identity", "authorization", "protocol_boundaries", "cryptography",
          "supply_chain", "audit_recovery", "agentic_ai", "kubernetes_runtime", "recovery"}
STEPS = {"create_target", "isolated_gate", "start_infrastructure", "restore_database",
         "restore_media", "critical_data_before", "migrations", "health", "django_check",
         "critical_data_verified", "security_gate"}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def file_hash(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def receipt_inventory(backup):
    need(backup.get("verified") is True and backup.get("backup_class") == "pre_update", "backup not verified")
    need(backup.get("instance_id") == "konnaxion-prod", "wrong backup source")
    ver = backup["verification"]
    need(ver.get("accepted") is True and ver.get("status") == "PASS", "backup verification not PASS")
    inv = {}
    prefix = backup["backup_path"] + "/"
    need(prefix == "/opt/konnaxion/backups/konnaxion-prod/pre_update/" + backup["backup_id"] + "/"
         and re.fullmatch(r"konnaxion-prod_\d{8}_\d{6}_pre_update", backup["backup_id"]), "wrong backup path")
    for row in ver["artifacts"]:
        path = row["path"]
        need(path.startswith(prefix), "artifact outside backup")
        name = path[len(prefix):]
        need(name in NAMES and name not in inv and row.get("exists") is True
             and HEX.fullmatch(row["sha256"]) and type(row["size_bytes"]) is int and row["size_bytes"] >= 0,
             "invalid backup member")
        if name != "backup-manifest.json":
            need(row.get("checksum_ok") is True and row.get("expected_sha256") == row["sha256"],
                 "artifact was not hash-verified")
        inv[name] = {"sha256": row["sha256"], "size": row["size_bytes"]}
    need(set(inv) == NAMES and sum(x["size"] for x in inv.values()) < LIMIT - 65536, "unsupported backup inventory/size")
    return inv


def validate_archive(data, inventory):
    need(len(data) <= LIMIT and set(inventory) == NAMES, "archive limit/inventory")
    seen = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive:
            need(member.isfile() and member.name in inventory and member.name not in seen,
                 "unexpected or linked archive member")
            expected = inventory[member.name]
            need(member.size == expected["size"], "archive member length mismatch")
            raw = archive.extractfile(member).read()
            need(digest(raw) == expected["sha256"], "archive member hash mismatch")
            seen[member.name] = digest(raw)
    need(set(seen) == NAMES, "missing archive members")
    return seen


def _key(password, salt):
    need(isinstance(password, bytes) and len(password) >= 16, "backup passphrase must be at least 16 UTF-8 bytes")
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password)


def encrypt_backup(data, password, inventory):
    validate_archive(data, inventory)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    header = MAGIC + salt + nonce
    aad = header + canonical(inventory)
    return header + AESGCM(_key(password, salt)).encrypt(nonce, data, aad)


def decrypt_archive(ciphertext, password, inventory):
    size = len(MAGIC)+28
    need(ciphertext.startswith(MAGIC) and size+16 <= len(ciphertext) <= LIMIT+size+16, "invalid encrypted archive")
    salt = ciphertext[len(MAGIC):len(MAGIC)+16]
    nonce = ciphertext[len(MAGIC)+16:size]
    data = AESGCM(_key(password,salt)).decrypt(nonce,ciphertext[size:],ciphertext[:size]+canonical(inventory))
    validate_archive(data, inventory)
    return data

def decrypt_verify(ciphertext, password, inventory):
    return validate_archive(decrypt_archive(ciphertext,password,inventory),inventory)


def verify_drill(drill, backup, inventory, candidate, offsite):
    need(drill.get("schema") == "kx.isolated-drill.v610" and drill.get("ok") is True
         and drill.get("cleaned") is True and drill.get("stopped") is True
         and drill.get("production_unchanged") is True
         and re.fullmatch(r"kxqual-[a-f0-9]{16}", drill.get("target", ""))
         and drill.get("capsule_id") == candidate and drill.get("backup_id") == backup["backup_id"]
         and drill.get("manifest_sha256") == inventory["backup-manifest.json"]["sha256"],
         "isolated restore not proven")
    started=datetime.fromisoformat(drill["started_at"])
    completed=datetime.fromisoformat(drill["completed_at"])
    now=datetime.now(timezone.utc)
    need(started.tzinfo is not None and completed.tzinfo is not None and started < completed <= now
         and now-completed < timedelta(hours=720), "invalid or stale drill times")
    steps = {row["step"] for row in drill.get("steps",[]) if row.get("status") == "PASS"}
    need(STEPS <= steps, "restore steps missing")
    before, after = drill["critical_counts_before"], drill["critical_counts_after"]
    need(type(before["worlds"]) is int and before["worlds"] >= 0 and before["worlds"] == after["worlds"]
         and type(before["migrations"]) is int and before["migrations"] > 0
         and after["migrations"] >= before["migrations"], "critical data not verified")
    need(offsite.get("verified") is True and offsite.get("inventory_sha256") == digest(canonical(inventory))
         and HEX.fullmatch(offsite.get("ciphertext_sha256", "")), "offsite copy not verified")


def make_attestation(*, evidence_type, issuer, release_digest, policy_digest, evidence, subject, statement, hours):
    """Sign only from the appropriate caller after verification/owner decision."""
    need(HEX.fullmatch(release_digest.removeprefix("sha256:")) and HEX.fullmatch(policy_digest.removeprefix("sha256:")),
         "missing digest")
    need("release_set_digest" not in subject, "subject override forbidden")
    now = datetime.now(timezone.utc)
    need(0 < hours <= 720, "invalid attestation lifetime")
    return {"schema":"konnaxiondiag.attestation.v1", "evidence_type":evidence_type, "issuer":issuer,
            "status":"PASS","subject":{"release_set_digest":release_digest, **subject},
            "policy_digest":policy_digest, "evidence_digest":"sha256:"+digest(canonical(evidence)),
            "nonce":os.urandom(16).hex(), "issued_at":now.isoformat(), "expires_at":(now+timedelta(hours=hours)).isoformat(),
            "statement":statement}


def reviewed_evidence(review, *, contract, release_digest, policy_digest, directory, now=None):
    """Validate owner review and hashes of real private evidence files.

    This is a receipt intake, not an automated interpretation of arbitrary audit
    content. A reviewer must evaluate the particular contract and own the decision.
    """
    now=now or datetime.now(timezone.utc)
    need(review.get("schema")=="kx.contract-owner-review.v610" and review.get("contract_id")==contract
         and review.get("release_set_digest")==release_digest and review.get("policy_digest")==policy_digest
         and review.get("decision")=="APPROVED_PASS", "no exact owner decision")
    need(isinstance(review.get("reviewer"),str) and bool(review["reviewer"].strip())
         and isinstance(review.get("finding"),str) and len(review["finding"].strip())>=40,
         "reviewer and actual finding required")
    when=datetime.fromisoformat(review["reviewed_at"].replace("Z","+00:00"))
    need(when.tzinfo is not None and 0 <= (now-when).total_seconds() <= 86400, "review stale or future")
    refs=review.get("artifacts")
    need(isinstance(refs,list) and 1<=len(refs)<=20, "real audit evidence files required")
    directory=Path(directory).resolve()
    seen=set()
    for ref in refs:
        name=ref["file"]
        need(isinstance(name,str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,150}",name)
             and name not in seen and HEX.fullmatch(ref["sha256"]), "unsafe evidence file reference")
        path=directory/name
        need(path.is_file() and not path.is_symlink() and path.resolve().parent==directory
             and 0<path.stat().st_size<=LIMIT and file_hash(path)==ref["sha256"], "audit evidence missing or changed")
        # Do not accept review template, prior attestation or requester report as its own evidence.
        need(not name.startswith(("review-template","qualification-required","qualification-context","scope-plan","contract-review","collection-","technical-audit")),
             "review/request is not evidence")
        seen.add(name)
    return {"review":review,"artifacts":refs}


# V6.10.1: reuse an already decrypt-verified immutable offsite receipt. Never
# represent a new decryption as performed, and never silently renew its date.
def reuse_verified_offsite(receipt, backup, inventory, encrypted, *,
                            expected_ciphertext, expected_inventory, expected_verified_at):
    encrypted = Path(encrypted)
    sidecar = encrypted.with_suffix(".inventory.json")
    need(receipt.get("schema") == "kx.offsite-recovery.v610"
         and receipt.get("verified") is True and receipt.get("backup_id") == backup["backup_id"]
         and receipt.get("ciphertext_sha256") == expected_ciphertext
         and receipt.get("inventory_sha256") == expected_inventory == digest(canonical(inventory))
         and receipt.get("verified_at") == expected_verified_at,
         "prior offsite verification does not match")
    need(encrypted.is_file() and not encrypted.is_symlink()
         and sidecar.is_file() and not sidecar.is_symlink()
         and Path(receipt["file"]).resolve() == encrypted.resolve()
         and Path(receipt["inventory_file"]).resolve() == sidecar.resolve()
         and 0 < encrypted.stat().st_size <= LIMIT+128
         and file_hash(encrypted) == expected_ciphertext, "encrypted backup missing or changed")
    need(json.loads(sidecar.read_text(encoding="utf-8-sig")) == {
        "schema":"kx.offsite-inventory.v610", "backup_id":backup["backup_id"], "inventory":inventory,
        "ciphertext_sha256":expected_ciphertext}, "offsite inventory changed")
    return receipt


# Collection is not attestation. The exact contract comes from the live pinned registry.
REVIEW_HINTS = {
    "SEC-01": (("identity","principal","auth","token"), "Verify identity namespaces, mapping and cross-identity negative cases."),
    "SEC-06": (("admission","pep","authorization","gate"), "Review every receiver-side trust boundary; confirm no sender-controlled authorization."),
    "SEC-07": (("admission","pep","policy","gate"), "Review independent decision/enforcement roles and explicit failure boundaries."),
    "SEC-08": (("action","allowlist","restore","bootstrap","permit"), "Audit actual privileged operation schemas, allowlists and arbitrary execution paths."),
    "SEC-10": (("auth","permission","tenant","object"), "Exercise object/property/function authorization with different actual principals."),
    "SEC-18": (("tenant","isolation","scope","world"), "Exercise two tenants across API, DB, cache, workers, storage and logs; a restore sandbox is not tenant qualification."),
    "SEC-20": (("key","signature","attestation","trust"), "Review key custody, purpose, rotation and revocation; distinct public fingerprints alone are partial evidence."),
    "SEC-23": (("signature","signing","purpose","attestation"), "Review signed preimage/domain boundaries and crypto migration/negative vectors."),
    "SEC-26": (("release","signature","source","qualification"), "Review who can change trusted source, build definitions and CI; tested main commits do not prove access governance."),
    "SEC-27": (("manifest","signature","provenance","release_set","offline"), "Independently verify builder provenance and source/artifact linkage, not just component hashes."),
    "SEC-32": (("release","policy","gate","preactivation","qualification"), "Review actual security delta, impacted controls and required tests for this exact ReleaseSet."),
    "SEC-42": (("denied","blocking","fail","invalid","admission","permit"), "Review fail-closed authorization transitions and continued service on evidence failure."),
    "SEC-47": (("actions","allowlist","permit","agent","policy"), "Review agent tool capability boundaries and effective authority; test denied out-of-scope actions."),
    "SEC-51": (("confirm","approval","attestation","admission","qualification"), "Review explicit human approval identity, exact subject, freshness, anti-replay and recorded outcome."),
}


def collect_review_material(rows, required, receipt, facts, refs):
    from xml.etree import ElementTree
    campaigns = {}
    for repo, report in receipt["tests"].items():
        path = Path(report["junitxml"])
        need(path.is_file() and not path.is_symlink() and file_hash(path) == report["sha256"], "test report changed")
        xml = ElementTree.parse(path).getroot()
        cases = list(xml.iter("testcase"))
        need(len(cases) == report["tests"] and len(cases) > 0
             and all(not any(case.find(x) is not None for x in ("failure","error","skipped")) for case in cases),
             "test evidence incomplete")
        campaigns[repo] = {"commit":receipt["heads"][repo], "report_sha256":report["sha256"],
                           "cases":[case.get("classname","")+"::"+case.get("name","") for case in cases]}
    out = []
    for cid in required:
        keywords, limitation = REVIEW_HINTS.get(cid, ((), "Contract-specific substantive evidence and independent review still required."))
        row = rows[cid]
        tests = {repo:[case for case in v["cases"] if any(k in case.lower() for k in keywords)]
                 for repo,v in campaigns.items()}
        out.append({"contract_id":cid, "name":row["name"], "control_intent":row["primary_failure_prevented"],
                    "authority_group":row["authority_group"],"decision":"NOT_ASSESSED",
                    "related_passed_tests":tests,
                    "source_references":{repo:v["references"].get(cid,[]) for repo,v in refs.items()},
                    "review_needed":limitation})
    return {"schema":"kx.technical-review-collection.v6101","status":"COLLECTION_ONLY_NOT_ATTESTATION",
            "release_set_digest":facts["release_set_digest"],"policy_digest":facts["policy_digest"],
            "measurements":facts,"campaigns":campaigns,"contracts":out}
