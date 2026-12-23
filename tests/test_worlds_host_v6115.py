import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, MagicMock, patch
import os
import tempfile
import unittest

P = Path(__file__).resolve().parents[1] / "scripts/run_isolated_django_pytest.py"
spec = importlib.util.spec_from_file_location("isolated_worlds", P)
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
NAME = "test_kx_lud_" + "a" * 16
BASE = {"ENGINE":"django.db.backends.postgresql", "NAME":"konnaxion", "HOST":"127.0.0.1", "PORT":55432}

class TestWorldsHost(unittest.TestCase):
    def test_exact_split_preserves_both_selections(self):
        args = [w.WORLDS_TESTS, "-q"]
        self.assertEqual(w._split_worlds_tests(args), args + ["--ignore=" + w.ISOLATION])
        args = [w.ISOLATION, w.WORLDS_TESTS + "/test_universes.py", w.WORLDS_TESTS + "/test_strict_routing.py", "-q"]
        self.assertEqual(w._split_worlds_tests(args), args[1:])
        with self.assertRaises(RuntimeError):
            w._split_worlds_tests(["-q", "--ignore=" + w.ISOLATION])

    def test_no_other_db(self):
        for field, value in [("HOST","10.0.0.1"), ("PORT",5432), ("NAME","prod"), ("ENGINE","sqlite3")]:
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                w._check_local_lab({**BASE, field:value}, NAME, "55432")
        w._check_local_lab(BASE, NAME, "55432")
        with self.assertRaises(RuntimeError):
            w._check_local_lab(BASE, "konnaxion", "55432")

    def test_flush_permitted_only_actual_ephemeral_db(self):
        db = MagicMock()
        db.vendor = "postgresql"
        db.settings_dict = {**BASE, "NAME":NAME + "_host"}
        cursor = db.cursor.return_value.__enter__.return_value
        cursor.fetchone.return_value = (NAME + "_host",)
        original = db.ops.sql_flush
        w._enable_worlds_test_flush(db, NAME + "_host", "55432")
        db.ops.sql_flush("style", ["users_user"], reset_sequences=True)
        original.assert_called_once_with("style", ["users_user"], reset_sequences=True, allow_cascade=True)
        cursor.fetchone.return_value = ("production",)
        with self.assertRaises(RuntimeError):
            db.ops.sql_flush("style", ["users_user"])
        original.assert_called_once()
        db.settings_dict["NAME"] = "konnaxion"
        with self.assertRaises(RuntimeError):
            db.ops.sql_flush("style", ["users_user"])

    def test_split_never_ignores_failure_and_propagates_both_results(self):
        with tempfile.TemporaryDirectory() as td:
            tmp_path=Path(td); engine=tmp_path/"worlds"; host=tmp_path/"host"
            for p in (engine/w.ISOLATION,host/"config/settings/test.py"):
                p.parent.mkdir(parents=True);p.touch()
            env={"DATABASE_URL":"postgresql://postgres:pw@127.0.0.1:55432/konnaxion",
                 "KX_DIAG_LOCAL_PG_PORT":"55432"}
            args=SimpleNamespace(project_root=str(engine),worlds_host_root=str(host),
                settings="worlds_config.settings",admin_host="127.0.0.1",basetemp=str(tmp_path/"temp"),
                db_name=NAME,pytest_args=[w.WORLDS_TESTS,"-q"])
            with patch.dict(os.environ,env), patch.object(w.subprocess,"run",return_value=SimpleNamespace(returncode=1)) as run:
                self.assertEqual(w._run_worlds_split(args),1)
                self.assertEqual(run.call_count,1)
                for rc in (1,0):
                    run.reset_mock()
                    run.side_effect=[SimpleNamespace(returncode=0),SimpleNamespace(returncode=rc)]
                    self.assertEqual(w._run_worlds_split(args),rc)
                    self.assertEqual(run.call_count,2)
                    cmd=run.call_args_list[1].args[0]
                    self.assertIn(NAME+"_host",cmd)
                    self.assertIn("--worlds-integration-flush",cmd)
                    self.assertIn(str(engine/w.ISOLATION),cmd)
                with patch.dict(os.environ,{"KX_DIAG_LOCAL_PG_PORT":"54444"}), self.assertRaises(RuntimeError):
                    w._run_worlds_split(args)
