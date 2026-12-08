"""Focused EkoH diagnostic; the product owns the executable regression suite."""
from __future__ import annotations

from diagcore.config import AppConfig
from diagcore.models import Finding
from diagcore.verdicts import CONFIG_ERROR, FAIL, PASS
from .common import command_probe, make_result, now, session_metadata, start_session, target_paths
from diagcore.commands import find_executable

_SUITES = {"N02": ("Backend", 1080), "N03": ("Frontend", 2100), "N04": ("Contracts", 780)}


def run_ekoh(config: AppConfig, level_id: str, level_name: str):
    started = now()
    suite, timeout = _SUITES[level_id]
    paths = target_paths(config)
    root = paths["root"]
    backend = paths["backend"]
    script = root / "scripts" / "Test-EkoH.ps1"
    fid = f"kx.ekoh.{suite.lower()}"
    metadata = {**session_metadata(config), "scope": "local-fixture-regression", "suite": suite,
                "http_browser_qualified": False, "release_authorized": False}
    if not script.is_file() or not script.resolve().is_relative_to(root.resolve()):
        finding = Finding(fid, CONFIG_ERROR, "Permanent EkoH test runner is absent or outside the target.",
                          "ekoh", path=str(script), recommendation="Apply the Konnaxion GC3a update first.")
        return make_result(level_id, level_name, started, [finding], metadata=metadata)
    finding, step = command_probe(
        config, finding_id=fid, label=f"EkoH {suite}",
        command=["pwsh", "-NoProfile", "-NonInteractive", "-File", str(script), "-Repo", str(root), "-Suite", suite],
        cwd=backend, timeout=timeout, optional=False,
        recommendation="Inspect the local suite output. Do not run against a live database.",
    )
    # A zero exit alone must not make an empty/incomplete wrapper pass.
    marker = f"EkoH qualification suite {suite} completed."
    if finding.severity == PASS and (step is None or marker not in step.output_tail.splitlines()):
        finding.severity = FAIL
        finding.message = "EkoH runner exited without its suite completion marker."
    return make_result(level_id, level_name, started, [finding],
                       output=step.output_tail if step else "", metadata=metadata)


def discover_ekoh(config: AppConfig, level_id: str, level_name: str):
    started = now()
    sid = start_session(config)
    paths = target_paths(config)
    root = paths["root"]
    findings = []
    required = {"backend": paths["backend"], "frontend": paths["frontend"],
                "worlds": paths["worlds_backend"]}
    for name, path in required.items():
        ok = path is not None and path.is_dir()
        findings.append(Finding(f"kx.ekoh.path.{name}", PASS if ok else CONFIG_ERROR,
                                f"EkoH {name} directory {'present' if ok else 'missing'}.",
                                "configuration", path=str(path) if path else None))
    script = root / "scripts" / "Test-EkoH.ps1"
    ok = script.is_file() and script.resolve().is_relative_to(root.resolve())
    findings.append(Finding("kx.ekoh.runner", PASS if ok else CONFIG_ERROR,
                            "Permanent EkoH runner present." if ok else "Permanent EkoH runner missing.",
                            "configuration", path=str(script)))
    for tool in ("pwsh", "node", "docker"):
        binary = find_executable(tool)
        findings.append(Finding(f"kx.ekoh.tool.{tool}", PASS if binary else CONFIG_ERROR,
                                f"{tool} {'available' if binary else 'missing'}.", "toolchain", path=binary))
    return make_result(level_id, level_name, started, findings,
                       metadata={"diagnostic_session_id": sid, "scope": "local-fixture-regression"})
