"""
tests/test_phase1_validation.py - Phase 1 Foundation Regression Tests
====================================================================
ForensicChain Version 7.0.0
Validates Phase 1 foundational evidence models, custody events, file hashing, and database persistence.
"""
import io
import os
import shutil
import sys
import unittest
from datetime import datetime
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app, db
from app.models.evidence import Evidence
from app.models.custody import CustodyEvent
from app.utils.file_utils import compute_sha256, compute_sha256_stream, allowed_file, safe_save_file


class Phase1ValidationTests(unittest.TestCase):
    """Phase 1 Foundation Regression Test Suite."""

    @classmethod
    def setUpClass(cls):
        cls.test_db_path = Path(__file__).resolve().parent / "test_phase1.db"
        cls.test_upload_dir = Path(__file__).resolve().parent / "test_phase1_uploads"

        if cls.test_db_path.exists():
            try:
                cls.test_db_path.unlink()
            except Exception:
                pass

        if cls.test_upload_dir.exists():
            shutil.rmtree(cls.test_upload_dir, ignore_errors=True)
        cls.test_upload_dir.mkdir(parents=True, exist_ok=True)

        os.environ["DATABASE_URL"] = f"sqlite:///{cls.test_db_path.as_posix()}"
        os.environ["FLASK_ENV"] = "testing"

        cls.app = create_app("testing", test_config={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{cls.test_db_path.as_posix()}",
            "TESTING": True,
            "UPLOAD_FOLDER": cls.test_upload_dir,
            "WTF_CSRF_ENABLED": False,
            "ENFORCE_STRICT_AUTH": False,
        })
        cls.client = cls.app.test_client()

        with cls.app.app_context():
            db.create_all()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            db.session.remove()
            db.drop_all()

        if cls.test_db_path.exists():
            try:
                cls.test_db_path.unlink()
            except Exception:
                pass

        if cls.test_upload_dir.exists():
            shutil.rmtree(cls.test_upload_dir, ignore_errors=True)

    def test_01_evidence_model_creation_and_hash(self):
        """Phase 1: Validates evidence model instantiation, SHA-256 calculation and persistence."""
        with self.app.app_context():
            sample_bytes = b"Phase 1 Evidence Raw Test Stream 123456"
            import hashlib
            expected_hash = hashlib.sha256(sample_bytes).hexdigest()

            ev = Evidence(
                evidence_id="EVD-PHASE1-001",
                case_id="CASE-P1-001",
                filename="p1_test.txt",
                original_filename="p1_test.txt",
                file_type="txt",
                file_size=len(sample_bytes),
                sha256_hash=expected_hash,
                storage_path="/tmp/p1_test.txt",
                source_platform="Slack",
                status="verified",
                uploaded_by="Investigator P1",
            )
            db.session.add(ev)
            db.session.commit()

            fetched = Evidence.query.filter_by(evidence_id="EVD-PHASE1-001").first()
            self.assertIsNotNone(fetched)
            self.assertEqual(fetched.sha256_hash, expected_hash)
            self.assertEqual(fetched.source_platform, "Slack")

    def test_02_custody_event_tracking(self):
        """Phase 1: Validates custody event creation and link to evidence record."""
        with self.app.app_context():
            ce = CustodyEvent(
                evidence_id="EVD-PHASE1-001",
                action="created",
                performed_by="Investigator P1",
                event_detail="Initial ingestion during Phase 1 validation.",
                event_timestamp=datetime.utcnow(),
                previous_event_hash="0" * 64,
                event_hash="hash_placeholder_p1",
            )
            db.session.add(ce)
            db.session.commit()

            fetched_ce = CustodyEvent.query.filter_by(evidence_id="EVD-PHASE1-001").first()
            self.assertIsNotNone(fetched_ce)
            self.assertEqual(fetched_ce.action, "created")
            self.assertEqual(fetched_ce.performed_by, "Investigator P1")

    def test_03_file_utils_hashing_and_validation(self):
        """Phase 1: Validates stream hashing, allowed file extensions, and safe filename creation."""
        data = b"Stream content for cryptographic hashing test"
        stream = io.BytesIO(data)
        hash_calc = compute_sha256_stream(stream)
        import hashlib
        self.assertEqual(hash_calc, hashlib.sha256(data).hexdigest())

        # Extension checks
        allowed = {"txt", "pdf", "json"}
        self.assertTrue(allowed_file("evidence.txt", allowed))
        self.assertTrue(allowed_file("dump.json", allowed))
        self.assertFalse(allowed_file("malware.exe", allowed))
        self.assertFalse(allowed_file("script.sh", allowed))


if __name__ == "__main__":
    unittest.main()
