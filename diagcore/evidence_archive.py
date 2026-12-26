"""Archive exact signed release-all evidence without granting or renewing admission.

The archive is a private historical record. It deliberately excludes raw logs,
temporary test trees, keys, configuration, and other unrelated campaign files.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import zipfile
from pathlib import Path

from .signing import canonical_bytes, verify_payload, SIGNATURE_SCHEMA, SIGNATURE_PURPOSE

LEVELS = tuple([f"N{i:02}" for i in range(12)] + ["S00","S01","S02","S03","S04","S04W"] + [f"S{i:02}" for i in range(5,15)])
NAMES = ("run.json", "summary.json", "release-set.json", "release-verdict.json", "release-verdict.sig") + tuple(
    f"levels/{level}/result.json" for level in LEVELS
)
MAX_FILE = 32 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024


def _path(p):
    p = os.path.abspath(os.fspath(p))
    if os.name == "nt" and not p.startswith("\\\\?\\"):
        p = "\\\\?\\UNC\\" + p[2:] if p.startswith("\\\\") else "\\\\?\\" + p
    return Path(p)


def _check(condition, message):
    if not condition:
        raise ValueError(message)


def _regular(path, directory=False):
    st = path.lstat()
    _check(not stat.S_ISLNK(st.st_mode) and not (getattr(st,"st_file_attributes",0) & getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0)),
           "Evidence contains a link/reparse point")
    _check(stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode),"Unexpected evidence file type")


def _read_files(root):
    _regular(root, True)
    data = {}
    size = 0
    for name in NAMES:
        p = root
        parts = Path(name).parts
        for d in parts[:-1]:
            p = p / d
            _regular(p, True)
        p = p / parts[-1]
        _regular(p)
        with p.open("rb") as stream:
            raw = stream.read(MAX_FILE+1)
        size += len(raw)
        _check(len(raw) <= MAX_FILE and size <= MAX_TOTAL,"Evidence size limit exceeded")
        data[name] = raw
    return data


def validate_archive(data, keys):
    """Check signed security observations, native campaign identity and signature.
    The S14 result and summary are correlating metadata, not separately signed.
    """
    docs = {name: json.loads(data[name]) for name in NAMES}
    run, summary, rs, verdict, sig = (docs[k] for k in NAMES[:5])
    _check(all(isinstance(x,dict) for x in docs.values()),"Invalid native evidence shape")
    _check(sig.get("schema")==SIGNATURE_SCHEMA and sig.get("purpose")==SIGNATURE_PURPOSE and
           sig.get("algorithm")=="ed25519" and any(verify_payload(verdict,sig,_path(k)) for k in keys),
           "Release verdict signature not verified with supplied public keys")
    _check(verdict.get("verdict")=="PASS" and verdict.get("release_set")==rs and rs.get("complete") is True,
           "Complete signed PASS release set required for this archive")
    _check(summary.get("verdict")=="PASS" and summary.get("expected_levels")==run.get("expected_levels")==list(LEVELS)
           and summary.get("target_protection") is None and not summary.get("continuation") and not verdict.get("campaign_continuation"),
           "Expected a complete, non-continued release-all campaign")
    _check(bool(run.get("run_id")) and run.get("run_id")==summary.get("run_id")==verdict.get("run_id")
           and all(x.get("campaign")=="release-all" for x in (run,summary,verdict))
           and bool(run.get("target_repo_root")) and run.get("target_repo_root")==summary.get("target_repo_root")==verdict.get("target_repo_root"),
           "Campaign identity mismatch")
    results=[docs[f"levels/{level}/result.json"] for level in LEVELS]
    for level,result in zip(LEVELS,results):
        allowed={"PASS"} if level.startswith("N") or level in ("S12","S14") else {"PASS","WARN"}
        _check(result.get("level_id")==level and result.get("run_id")==run["run_id"] and result.get("verdict") in allowed,
               "Level identity/verdict mismatch: "+level)
    _check([(r.get("id"),r.get("verdict")) for r in summary["levels"]]==[(level,r["verdict"]) for level,r in zip(LEVELS,results)],
           "Summary differs from results")
    digest="sha256:"+hashlib.sha256(canonical_bytes(results[:-1])).hexdigest()
    _check(digest==rs.get("security_evidence_set_digest")==verdict.get("security",{}).get("security_evidence_set_digest"),
           "Signed evidence digest mismatch")
    return {"state":"ARCHIVED_NOT_ADMITTED","run_id":run["run_id"],"release_set_digest":rs.get("release_set_digest"),
            "evidence_digest":digest,"admission_checked":False}


def archive_campaign(current, destination, keys):
    """New ZIP only; verify source, ZIP bytes, signature. Never writes to source."""
    root, dest = _path(current), _path(destination)
    # Do not allow output under the campaign being snapshotted.
    _check(root.resolve() not in dest.resolve().parents and dest.resolve()!=root.resolve(),
           "Archive destination must be outside campaign")
    _regular(dest.parent,True)
    data=_read_files(root)
    receipt=validate_archive(data,keys)
    hashes={name:hashlib.sha256(raw).hexdigest() for name,raw in data.items()}
    receipt["files"]=hashes
    if dest.exists():
        raise FileExistsError("Archive already exists")
    try:
        with zipfile.ZipFile(dest,"x",compression=zipfile.ZIP_DEFLATED,allowZip64=True) as z:
            for name,raw in data.items():
                z.writestr(name,raw)
            z.writestr("archive-receipt.json",json.dumps(receipt,indent=2))
        with zipfile.ZipFile(dest,"r") as z:
            _check(z.testzip() is None and all(hashlib.sha256(z.read(n)).hexdigest()==h for n,h in hashes.items()),
                   "Archive byte verification failed")
            validate_archive({n:z.read(n) for n in NAMES},keys)
        _check(_read_files(root)==data,"Source evidence changed during archive")
    except Exception:
        # Leave any partial archive untouched for explicit operator inspection.
        raise
    return receipt
