import hashlib
from pathlib import Path
from unittest.mock import Mock
import pytest
from profiles.levelup.konnaxion_diag import source_audit, checks
from diagcore.config import AppConfig

def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()

def test_exact_csrf_review_invalidated_by_source_or_client(tmp_path, monkeypatch):
    code = "api.post('x', data)"
    client = "verified client"
    (tmp_path / "api.ts").write_text(client)
    monkeypatch.setattr(source_audit, "_REVIEWED_CSRF", {
        "a.ts": (digest(code), "reviewed", digest(client)),
    })
    assert source_audit._reviewed_csrf(tmp_path, "a.ts", code) == "reviewed"
    assert source_audit._reviewed_csrf(tmp_path, "b.ts", code) is None
    assert source_audit._reviewed_csrf(tmp_path, "a.ts", code + ";fetch('x')") is None
    (tmp_path / "api.ts").write_text("changed client")
    assert source_audit._reviewed_csrf(tmp_path, "a.ts", code) is None

def test_worlds_fixture_scope_isolated(tmp_path, monkeypatch):
    engine = tmp_path / "worlds/backend"
    seed = engine / "seed-data/worlds"
    for name in ("demo-alpha","demo-beta"):
        p = seed / name / "world.yaml"
        p.parent.mkdir(parents=True); p.write_text("test")
    cfg = AppConfig({"target_repo_root":str(tmp_path),
                     "konnaxion":{"worlds":{"test_seed_root":str(seed)}},
                     "env":{"KONNAXION_WORLD_SEED_ROOT":"canonical"}}, tmp_path)
    monkeypatch.setattr(checks,"target_paths",lambda config:{"worlds_backend":engine})
    monkeypatch.setattr(checks,"_pytest_isolated_command",lambda *a,**kw:(["pytest"],"test_db"))
    f=Mock(data={}); probe=Mock(return_value=(f,None))
    monkeypatch.setattr(checks,"command_probe",probe)
    args=dict(finding_id="kx.worlds.backend-tests",label="Worlds",command=["pytest"],cwd=engine,timeout=1,optional=False)
    checks._pytest_probe_with_clean_db_retry(cfg,**args)
    actual=probe.call_args.args[0]
    assert actual.data["env"]["KONNAXION_WORLD_SEED_ROOT"] == str(seed)
    assert cfg.data["env"]["KONNAXION_WORLD_SEED_ROOT"] == "canonical"
    with pytest.raises(ValueError):
        checks._pytest_probe_with_clean_db_retry(cfg,**{**args,"cwd":tmp_path})
    checks._pytest_probe_with_clean_db_retry(cfg,**{**args,"finding_id":"other"})
    assert probe.call_args.args[0] is cfg
