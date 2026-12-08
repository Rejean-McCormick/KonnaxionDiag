from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from diagcore.config import AppConfig
from diagcore.manifest import load_manifest, resolve_selection
from diagcore.models import Finding
from diagcore.verdicts import CONFIG_ERROR, FAIL, PASS
from profiles.levelup.konnaxion_diag import ekoh, checks

ROOT = Path(__file__).resolve().parents[1]


def cfg(tmp_path):
    root = tmp_path / "Konnaxion"
    (root / "backend").mkdir(parents=True)
    (root / "frontend").mkdir()
    (root / "scripts").mkdir()
    return AppConfig({"target_repo_root": str(root)}, ROOT)


def test_existing_taxonomy_and_campaign():
    m = load_manifest(ROOT)
    assert [x["id"] for x in resolve_selection(m, "ekoh-validation")] == ["N00", "N02", "N03", "N04"]
    assert not m["campaigns"]["ekoh-validation"].get("final_release_gate")
    assert m["campaigns"]["release-all"]["final_release_gate"]


def test_missing_runner_never_passes(tmp_path):
    config = cfg(tmp_path)
    with patch.object(ekoh, "command_probe") as call:
        result = ekoh.run_ekoh(config, "N02", "Backend")
    assert result.verdict == CONFIG_ERROR
    call.assert_not_called()


def test_suite_delegation_and_completion(tmp_path):
    config = cfg(tmp_path)
    (config.target_root_path / "scripts/Test-EkoH.ps1").touch()
    for level, suite in [("N02", "Backend"), ("N03", "Frontend"), ("N04", "Contracts")]:
        f = Finding("probe", PASS, "ok", "test")
        with patch.object(ekoh, "command_probe", return_value=(f, SimpleNamespace(output_tail=f"EkoH qualification suite {suite} completed.\n"))) as call:
            result = ekoh.run_ekoh(config, level, suite)
        assert result.verdict == PASS
        args = call.call_args.kwargs
        assert args["command"][-2:] == ["-Suite", suite]
        assert args["command"][0:4] == ["pwsh", "-NoProfile", "-NonInteractive", "-File"]
        assert args["optional"] is False
        assert result.metadata["release_authorized"] is False


def test_missing_marker_and_failure(tmp_path):
    config = cfg(tmp_path)
    (config.target_root_path / "scripts/Test-EkoH.ps1").touch()
    for verdict, output in [(PASS, ""), (FAIL, "EkoH qualification suite Backend completed.")]:
        with patch.object(ekoh, "command_probe", return_value=(Finding("probe", verdict, "x", "test"), SimpleNamespace(output_tail=output))):
            assert ekoh.run_ekoh(config, "N02", "Backend").verdict == FAIL


def test_focus_routing_does_not_change_ordinary_checks(tmp_path, monkeypatch):
    config = cfg(tmp_path)
    monkeypatch.setenv("LEVELUPDIAG_CAMPAIGN", "ekoh-validation")
    with patch.object(ekoh, "run_ekoh", return_value="focused") as call:
        assert checks.run_domain(config, "N02", "Backend") == "focused"
        call.assert_called_once()
    monkeypatch.setenv("LEVELUPDIAG_CAMPAIGN", "full-local")
    with patch.dict(checks.CHECKS, {"N02": lambda *args: "ordinary"}):
        assert checks.run_domain(config, "N02", "Backend") == "ordinary"


def test_discovery_missing_requirements_is_not_pass(tmp_path):
    config = cfg(tmp_path)
    with patch.object(ekoh, "find_executable", return_value=None):
        result = ekoh.discover_ekoh(config, "N00", "Discovery")
    assert result.verdict == CONFIG_ERROR
    assert all("git" not in f.id for f in result.findings)


def test_campaign_does_not_invoke_git_restore_or_release(tmp_path, monkeypatch):
    from diagcore import runner
    from diagcore.utils import write_json

    config = cfg(tmp_path)
    # Even when legacy target protection is on, the focused campaign never
    # invokes the Git-based guard or restores other working files.
    config.data['execution'] = {'protect_tracked_files': True, 'allow_target_mutation': False}
    called = []

    def forbidden(*args, **kwargs):
        raise AssertionError('Unexpected Git, restore, or release operation')

    def fake_worker(command, **kwargs):
        level = command[command.index('--level') + 1]
        called.append(level)
        dest = Path(command[command.index('--output') + 1])
        write_json(dest, {'level_id': level, 'level_name': level, 'profile': 'levelup',
                          'verdict': 'PASS', 'findings': [], 'artifacts': []})
        return SimpleNamespace(returncode=0, stderr=b'')

    for name in ('_git_status', '_snapshot_paths', '_restore_paths', 'build_final_release_verdict'):
        monkeypatch.setattr(runner, name, forbidden)
    monkeypatch.setattr(runner.subprocess, 'run', fake_worker)
    summary, code, path = runner.run_campaign('ekoh-validation', config=config)
    assert called == ['N00', 'N02', 'N03', 'N04']
    assert code == 0 and summary['verdict'] == 'PASS'
    assert summary['final_release_verdict'] is None
    assert not (path / 'release-verdict.json').exists()
