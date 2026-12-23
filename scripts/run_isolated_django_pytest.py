from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run pytest-django against a LevelUpDiag-owned isolated PostgreSQL test database."
    )
    parser.add_argument("--db-name", required=True)
    parser.add_argument("--settings", default="config.settings.test")
    parser.add_argument("--admin-host", default="")
    parser.add_argument("--project-root", default="")
    parser.add_argument("--basetemp", default="")
    parser.add_argument("--extra-pythonpath", action="append", default=[])
    parser.add_argument("--worlds-host-root", default="")
    parser.add_argument("--worlds-integration-flush", action="store_true")
    parser.add_argument("pytest_args", nargs=argparse.REMAINDER)
    return parser


def _normalize_pytest_args(values: list[str]) -> list[str]:
    args = list(values)
    if args and args[0] == "--":
        args = args[1:]

    # The target project currently injects --reuse-db from pyproject.toml.
    # LevelUpDiag must own the complete lifecycle instead, so explicitly strip
    # persistence flags from configured commands and override addopts below.
    # It also owns pytest's temporary root: a target command must not redirect
    # us back to pytest's shared %TEMP%/pytest-of-<user> tree on Windows.
    normalized: list[str] = []
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in {"--reuse-db", "--create-db"}:
            continue
        if arg == "--basetemp":
            skip_next = True
            continue
        if arg.startswith("--basetemp="):
            continue
        normalized.append(arg)
    return normalized


def _connection_kwargs(database: dict[str, Any], *, admin_host: str = "") -> dict[str, Any]:
    kwargs: dict[str, Any] = {}
    mapping = {
        "NAME": "dbname",
        "USER": "user",
        "PASSWORD": "password",
        "HOST": "host",
        "PORT": "port",
    }
    for source, target in mapping.items():
        value = database.get(source)
        if value not in (None, ""):
            kwargs[target] = value
    if admin_host:
        kwargs["host"] = admin_host

    # Diagnostics should fail fast when PostgreSQL is unreachable instead of
    # burning minutes before the actual test suite can even start.  Respect an
    # explicit project value, otherwise cap the admin pre/post-cleanup probe.
    kwargs.setdefault("connect_timeout", 5)

    options = database.get("OPTIONS", {})
    if isinstance(options, dict):
        # psycopg accepts normal libpq connection parameters such as sslmode
        # and channel_binding. Django-only options are intentionally excluded.
        for key in ("sslmode", "channel_binding", "connect_timeout", "application_name"):
            value = options.get(key)
            if value not in (None, ""):
                kwargs[key] = value
    return kwargs


def _drop_database(database: dict[str, Any], test_db_name: str, *, admin_host: str = "") -> None:
    import psycopg
    from psycopg import sql

    kwargs = _connection_kwargs(database, admin_host=admin_host)
    if not kwargs.get("dbname"):
        raise RuntimeError("default database NAME is empty; cannot open an administrative connection")

    with psycopg.connect(**kwargs, autocommit=True) as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT pg_terminate_backend(pid)
                FROM pg_stat_activity
                WHERE datname = %s
                  AND pid <> pg_backend_pid()
                """,
                (test_db_name,),
            )
            cursor.execute(
                sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(test_db_name))
            )


def _activate_project_root(value: str, extra_pythonpaths: list[str] | None = None) -> Path:
    """Make the target Django project importable before importing settings.

    Python sets sys.path[0] to this wrapper's scripts directory when executed
    by filename, not to subprocess cwd.  LevelUpDiag runs this wrapper from the
    Konnaxion backend, so make that backend explicit on sys.path/PYTHONPATH.
    """
    project_root = Path(value).expanduser().resolve() if value else Path.cwd().resolve()
    os.chdir(project_root)
    root_text = str(project_root)
    if root_text not in sys.path:
        sys.path.insert(0, root_text)
    existing = os.environ.get("PYTHONPATH", "")
    parts = [part for part in existing.split(os.pathsep) if part]

    additions = [root_text]
    for raw in extra_pythonpaths or []:
        if not raw:
            continue
        extra = str(Path(raw).expanduser().resolve())
        if extra not in sys.path:
            sys.path.insert(0, extra)
        additions.append(extra)

    ordered = []
    for item in [*additions, *parts]:
        if item and item not in ordered:
            ordered.append(item)
    os.environ["PYTHONPATH"] = os.pathsep.join(ordered)
    return project_root


# Only the two existing native Worlds probes use this split. No other tests
# change settings, and no failing/omitted child can become a PASS.
WORLDS_TESTS = "konnaxion/worlds/tests"
ISOLATION = WORLDS_TESTS + "/test_multiworld_isolation.py"


def _split_worlds_tests(values):
    args = _normalize_pytest_args(values)
    full = [WORLDS_TESTS, "-q"]
    deep = [ISOLATION, WORLDS_TESTS + "/test_universes.py",
            WORLDS_TESTS + "/test_strict_routing.py", "-q"]
    if args == full:
        return [*full, "--ignore=" + ISOLATION]
    if args == deep:
        return deep[1:]
    raise RuntimeError("Unexpected Worlds test selection; no tests silently omitted")


def _check_local_lab(database, db_name, expected_port):
    # The launcher creates a disposable PostgreSQL container on loopback.
    # No cascade on a generic database, production alias or reused DB.
    if not (re.fullmatch(r"test_kx_lud_[0-9a-f]{16}(?:_host)?", db_name)
            and database.get("ENGINE") == "django.db.backends.postgresql"
            and database.get("NAME") == "konnaxion"
            and database.get("HOST") == "127.0.0.1"
            and str(database.get("PORT")) == expected_port
            and expected_port.isdecimal() and 1024 <= int(expected_port) <= 65535):
        raise RuntimeError("Worlds integration requires the disposable local DB")


def _enable_worlds_test_flush(connection, db_name, port):
    original = connection.ops.sql_flush

    def sql_flush(style, tables, *, reset_sequences=False, allow_cascade=False):
        cfg = connection.settings_dict
        if not (connection.vendor == "postgresql" and cfg.get("NAME") == db_name
                and cfg.get("HOST") == "127.0.0.1" and str(cfg.get("PORT")) == port):
            raise RuntimeError("Refusing cascade outside the dedicated test DB")
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_database()")
            if cursor.fetchone() != (db_name,):
                raise RuntimeError("Unexpected actual database during test flush")
        return original(style, tables, reset_sequences=reset_sequences, allow_cascade=True)

    connection.ops.sql_flush = sql_flush


def _run_worlds_split(args):
    engine = Path(args.project_root).resolve()
    host = Path(args.worlds_host_root).resolve()
    if (args.settings != "worlds_config.settings"
            or args.admin_host != "127.0.0.1" or not args.basetemp
            or not (engine / ISOLATION).is_file()
            or not (host / "config/settings/test.py").is_file()):
        raise RuntimeError("Invalid Worlds split context")
    # Verify the local lab connection before either child can open a DB.
    from urllib.parse import urlsplit
    raw = urlsplit(os.environ.get("DATABASE_URL", ""))
    port = os.environ.get("KX_DIAG_LOCAL_PG_PORT", "")
    if (raw.scheme not in ("postgresql", "postgres") or raw.hostname != "127.0.0.1"
            or raw.path != "/konnaxion" or str(raw.port) != port):
        raise RuntimeError("Missing disposable lab connection")
    _check_local_lab({"ENGINE":"django.db.backends.postgresql", "NAME":"konnaxion",
                      "HOST":raw.hostname, "PORT":raw.port}, args.db_name, port)
    standalone = _split_worlds_tests(args.pytest_args)
    entry = [sys.executable, "-B", str(Path(__file__).resolve())]
    shared = ["--admin-host", args.admin_host]
    print("WORLDS: standalone engine tests", flush=True)
    code = subprocess.run([*entry, *shared, "--db-name", args.db_name,
                          "--settings", "worlds_config.settings", "--project-root", str(engine),
                          "--basetemp", args.basetemp, "--", *standalone],
                          cwd=engine, check=False).returncode
    if code:
        return code
    print("WORLDS: host-domain Alpha/Beta integration test", flush=True)
    return subprocess.run([*entry, *shared, "--db-name", args.db_name + "_host",
                           "--settings", "config.settings.test", "--project-root", str(host),
                           "--extra-pythonpath", str(engine), "--basetemp", args.basetemp + "-host",
                           "--worlds-integration-flush", "--", str(engine / ISOLATION), "-q"],
                           cwd=host, check=False).returncode


def main() -> int:
    args = _parser().parse_args()
    if args.worlds_host_root:
        if args.worlds_integration_flush:
            raise RuntimeError("Conflicting Worlds modes")
        return _run_worlds_split(args)
    pytest_args = _normalize_pytest_args(args.pytest_args)
    _activate_project_root(args.project_root, args.extra_pythonpath)

    os.environ["DJANGO_SETTINGS_MODULE"] = args.settings
    os.environ["LEVELUPDIAG_TEST_DB_NAME"] = args.db_name

    from django.conf import settings
    from django.db import connections

    database = dict(settings.DATABASES["default"])
    database["OPTIONS"] = dict(database.get("OPTIONS", {}))
    if args.worlds_integration_flush:
        port = os.environ.get("KX_DIAG_LOCAL_PG_PORT", "")
        if (args.settings != "config.settings.test" or args.admin_host != "127.0.0.1"
                or len(args.extra_pythonpath) != 1
                or pytest_args != [str(Path(args.extra_pythonpath[0]).resolve() / ISOLATION), "-q"]
                or set(settings.DATABASES) != {"default"} or not args.db_name.endswith("_host")):
            raise RuntimeError("Unexpected integration cleanup scope")
        _check_local_lab(database, args.db_name, port)
        _enable_worlds_test_flush(connections["default"], args.db_name, port)

    # Remove a database left behind by an interrupted run that reused the same
    # run/probe identifier. This is expected to be a no-op normally.
    try:
        _drop_database(database, args.db_name, admin_host=args.admin_host)
    except Exception as exc:  # noqa: BLE001 - unique DB names let the real test still run.
        print(f"LEVELUPDIAG_DB_PRE_CLEANUP_WARN: {type(exc).__name__}: {exc}", file=sys.stderr)
        print(
            "LEVELUPDIAG_DB_PRE_CLEANUP_CONTINUE: proceeding because the database "
            "name is unique to this diagnostic run.",
            file=sys.stderr,
        )

    settings.DATABASES["default"].setdefault("TEST", {})["NAME"] = args.db_name

    # Override target-project addopts so --reuse-db from pyproject.toml cannot
    # silently defeat LevelUpDiag isolation. Keep the canonical Konnaxion
    # settings module and import mode explicit.
    #
    # On Windows, pytest's default numbered temp root creates a
    # ``pytest-current`` junction/symlink under %TEMP%/pytest-of-<user>. Some
    # machines deny stat/cleanup of that link (WinError 5) even when all tests
    # passed. LevelUpDiag therefore gives every probe a private, ordinary
    # basetemp directory under its own control tree.
    basetemp = Path(args.basetemp).expanduser().resolve(strict=False) if args.basetemp else (
        project_root / ".konnaxiondiag-pytest" / args.db_name
    ).resolve(strict=False)
    basetemp.parent.mkdir(parents=True, exist_ok=True)

    effective_pytest_args = [
        "-o",
        f"addopts=--ds={args.settings} --import-mode=importlib",
        "--create-db",
        "--basetemp",
        str(basetemp),
        *pytest_args,
    ]

    pytest_code = 1
    cleanup_error: Exception | None = None
    try:
        import pytest

        pytest_code = int(pytest.main(effective_pytest_args))
    finally:
        try:
            connections.close_all()
        finally:
            try:
                _drop_database(database, args.db_name, admin_host=args.admin_host)
            except Exception as exc:  # noqa: BLE001 - report deterministic cleanup failure.
                cleanup_error = exc

    if cleanup_error is not None:
        print(
            f"LEVELUPDIAG_DB_CLEANUP_WARN: {type(cleanup_error).__name__}: {cleanup_error}",
            file=sys.stderr,
        )
        print(
            "LEVELUPDIAG_DB_CLEANUP_CONTINUE: preserving the pytest verdict; "
            "the next run uses a different isolated database name.",
            file=sys.stderr,
        )

    return 1 if args.worlds_integration_flush and cleanup_error is not None else pytest_code


if __name__ == "__main__":
    raise SystemExit(main())
