"""
Standalone test for database path fix — run from any directory.
"""
import sys
import os
import pathlib
import unittest
import tempfile
import shutil

# Always add forensics_app to sys.path
_HERE = pathlib.Path(__file__).resolve().parent          # tests/
_ROOT = _HERE.parent                                      # forensics_app/
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from dotenv import load_dotenv
load_dotenv(_ROOT / ".env", override=False)


class TestDatabasePathResolution(unittest.TestCase):
    """Tests for the config._resolve_db_uri() function."""

    def setUp(self):
        from config import _resolve_db_uri, BASE_DIR, _DEFAULT_DB_PATH
        self._resolve = _resolve_db_uri
        self._base    = BASE_DIR
        self._default = _DEFAULT_DB_PATH

    def test_01_empty_env_produces_absolute_default(self):
        """Empty DATABASE_URL falls back to absolute default path."""
        uri = self._resolve("", self._default)
        self.assertTrue(uri.startswith("sqlite:///"), uri)
        path = uri[len("sqlite:///"):]
        self.assertTrue(pathlib.Path(path).is_absolute(), f"Not absolute: {path}")

    def test_02_relative_3slash_resolved_to_absolute(self):
        """sqlite:///instance/forensics.db (relative) is resolved to absolute."""
        uri = self._resolve("sqlite:///instance/forensics.db", self._default)
        path = uri[len("sqlite:///"):]
        self.assertTrue(pathlib.Path(path).is_absolute(), f"Not absolute: {path}")

    def test_03_absolute_4slash_passthrough(self):
        """sqlite:////abs/path.db is returned unchanged."""
        raw = "sqlite:////abs/path/db.sqlite"
        result = self._resolve(raw, self._default)
        self.assertEqual(result, raw)

    def test_04_postgresql_passthrough(self):
        """PostgreSQL URIs pass through without modification."""
        pg = "postgresql://user:pass@localhost/forensics"
        result = self._resolve(pg, self._default)
        self.assertEqual(result, pg)

    def test_05_resolved_path_points_to_base_dir(self):
        """Relative path is resolved against BASE_DIR, not CWD."""
        uri = self._resolve("sqlite:///instance/forensics.db", self._default)
        path = pathlib.Path(uri[len("sqlite:///"):])
        self.assertTrue(str(path).startswith(str(self._base)),
                        f"Path {path} not under BASE_DIR {self._base}")


class TestInstanceDirectoryCreation(unittest.TestCase):
    """Tests for _ensure_db_directory() auto-creation logic."""

    def setUp(self):
        from app import _ensure_db_directory
        self._ensure = _ensure_db_directory
        self._tmp = pathlib.Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_06_non_sqlite_uri_returns_none(self):
        """Non-SQLite URIs return None (no directory action)."""
        result = self._ensure("postgresql://user:pass@localhost/db")
        self.assertIsNone(result)

    def test_07_missing_parent_dir_is_created(self):
        """Missing parent directory is auto-created before db.create_all()."""
        new_dir = self._tmp / "new_subdir"
        db_path = new_dir / "test.db"
        uri = f"sqlite:///{db_path}"
        self.assertFalse(new_dir.exists(), "Pre-condition: dir should not exist")
        result = self._ensure(uri)
        self.assertTrue(new_dir.exists(), "Directory was not created")
        self.assertEqual(result.resolve(), db_path.resolve())

    def test_08_existing_db_file_is_not_touched(self):
        """Existing database file is never deleted or recreated."""
        db_path = self._tmp / "existing.db"
        # Write a known sentinel byte sequence
        db_path.write_bytes(b"EXISTING_DATABASE_SENTINEL_12345")
        mtime_before = db_path.stat().st_mtime

        uri = f"sqlite:///{db_path}"
        self._ensure(uri)

        # File must still exist and be unmodified
        self.assertTrue(db_path.exists())
        self.assertEqual(db_path.read_bytes(), b"EXISTING_DATABASE_SENTINEL_12345")
        self.assertEqual(db_path.stat().st_mtime, mtime_before)

    def test_09_already_existing_dir_is_accepted(self):
        """Already-existing parent directory does not raise an error."""
        db_path = self._tmp / "already_there.db"
        uri = f"sqlite:///{db_path}"
        try:
            self._ensure(uri)
        except Exception as exc:
            self.fail(f"_ensure_db_directory raised unexpectedly: {exc}")


class TestApplicationConnectivity(unittest.TestCase):
    """Tests that the fixed application actually connects to the existing database."""

    @classmethod
    def setUpClass(cls):
        from app import create_app, db as _db
        cls.app = create_app("testing")
        cls.db  = _db

    def test_10_app_starts_without_error(self):
        """Application factory returns a Flask app without raising OperationalError."""
        self.assertIsNotNone(self.app)

    def test_11_database_uri_is_absolute_sqlite(self):
        """Configured SQLALCHEMY_DATABASE_URI is an absolute SQLite path."""
        uri = self.app.config["SQLALCHEMY_DATABASE_URI"]
        # In-memory testing URI is acceptable
        if uri == "sqlite:///:memory:":
            return
        self.assertTrue(uri.startswith("sqlite:///"), uri)
        path = pathlib.Path(uri[len("sqlite:///"):])
        self.assertTrue(path.is_absolute(), f"URI path is not absolute: {path}")

    def test_12_db_connectivity_users_table(self):
        """Database connection works; users table is accessible."""
        with self.app.app_context():
            count = self.db.session.execute(
                self.db.text("SELECT COUNT(*) FROM users")
            ).scalar()
            self.assertIsInstance(count, int)
            self.assertGreaterEqual(count, 0)

    def test_13_existing_data_is_preserved(self):
        """Existing forensic records are intact after the path fix."""
        with self.app.app_context():
            ev_count = self.db.session.execute(
                self.db.text("SELECT COUNT(*) FROM evidence")
            ).scalar()
            lb_count = self.db.session.execute(
                self.db.text("SELECT COUNT(*) FROM ledger_blocks")
            ).scalar()
            # In-memory test DB starts fresh — only validate when real DB is used
            uri = self.app.config["SQLALCHEMY_DATABASE_URI"]
            if "forensics.db" in uri:
                self.assertGreater(ev_count, 0, "Evidence records missing")
                self.assertGreater(lb_count, 0, "Ledger blocks missing")

    def test_14_no_duplicate_database_created(self):
        """Only one database file exists in the instance directory."""
        instance_dir = _ROOT / "instance"
        if not instance_dir.exists():
            return
        db_files = list(instance_dir.glob("*.db"))
        names = [f.name for f in db_files]
        self.assertIn("forensics.db", names, f"forensics.db not found in {instance_dir}")
        duplicates = [n for n in names if n != "forensics.db" and "forensics" in n and not n.startswith("forensics_backup_")]
        self.assertEqual(duplicates, [], f"Duplicate database files found: {duplicates}")


if __name__ == "__main__":
    import unittest
    runner = unittest.TextTestRunner(verbosity=2)
    loader = unittest.TestLoader()
    suite  = loader.loadTestsFromModule(sys.modules[__name__])
    result = runner.run(suite)
    print()
    total  = result.testsRun
    passed = total - len(result.failures) - len(result.errors)
    print("=" * 55)
    print(f"  DB PATH FIX — Tests: {total} | Passed: {passed} | Failed: {len(result.failures)+len(result.errors)}")
    print("=" * 55)
    sys.exit(0 if result.wasSuccessful() else 1)
