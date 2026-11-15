"""
app/__init__.py - Flask Application Factory
Cybersecurity Digital Forensics Investigation Platform
"""
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from config import config_map

# Initialize SQLAlchemy extension (bound to app later via factory)
db = SQLAlchemy()


def create_app(config_name: str = "development", test_config: dict = None) -> Flask:
    """
    Application factory function.
    Creates and configures the Flask application instance.

    Args:
        config_name: Configuration environment name ('development', 'testing', 'production')
        test_config: Optional dictionary of configuration overrides

    Returns:
        Configured Flask application instance
    """
    app = Flask(__name__, instance_relative_config=True)

    # Load configuration from config map
    cfg = config_map.get(config_name, config_map["default"])
    app.config.from_object(cfg)

    # Check environment variable for dynamic database URL
    import os
    if "DATABASE_URL" in os.environ:
        app.config["SQLALCHEMY_DATABASE_URI"] = os.environ["DATABASE_URL"]

    # Apply explicit test configuration overrides
    if test_config:
        app.config.update(test_config)

    # Ensure upload folder exists
    app.config["UPLOAD_FOLDER"].mkdir(parents=True, exist_ok=True)

    # Initialize extensions with the app
    db.init_app(app)

    # Register Blueprints (route modules)
    _register_blueprints(app)

    # Security hooks & Context Processors
    _register_security_and_handlers(app)

    # Create database tables and seed synthetic data
    with app.app_context():
        db.create_all()
        _run_migrations()   # Phase 6: backward-compatible schema migration
        _seed_database()
        _seed_users()       # Phase 6: seed investigator accounts if empty
        _seed_ledger()      # Phase 2: initialise cryptographic ledger

    return app


def _register_blueprints(app: Flask) -> None:
    """Register all route blueprints with the Flask application."""
    from app.routes.main import main_bp
    from app.routes.evidence import evidence_bp
    from app.routes.custody import custody_bp
    from app.routes.analysis import analysis_bp
    from app.routes.reports import reports_bp
    from app.routes.settings import settings_bp
    from app.routes.blockchain import blockchain_bp   # Phase 2
    from app.routes.investigation import investigation_bp # Phase 4
    from app.routes.auth import auth_bp              # Phase 6
    from app.routes.admin import admin_bp            # Phase 6

    app.register_blueprint(main_bp)
    app.register_blueprint(evidence_bp, url_prefix="/evidence")
    app.register_blueprint(custody_bp, url_prefix="/custody")
    app.register_blueprint(analysis_bp, url_prefix="/analysis")
    app.register_blueprint(reports_bp, url_prefix="/reports")
    app.register_blueprint(settings_bp, url_prefix="/settings")
    app.register_blueprint(blockchain_bp, url_prefix="/blockchain")  # Phase 2
    app.register_blueprint(investigation_bp, url_prefix="/investigation")  # Phase 4
    app.register_blueprint(auth_bp, url_prefix="/auth")  # Phase 6
    app.register_blueprint(admin_bp, url_prefix="/admin")  # Phase 6


def _register_security_and_handlers(app: Flask) -> None:
    """Register CSRF validation, template context processors, and error handlers."""
    from flask import request, jsonify, render_template

    @app.context_processor
    def inject_user_and_csrf():
        from app.utils.security import get_current_user, generate_csrf_token
        return {
            "current_user": get_current_user(),
            "csrf_token": generate_csrf_token,
        }

    @app.before_request
    def before_request_security():
        from app.utils.security import validate_csrf
        validate_csrf()

    @app.errorhandler(400)
    def bad_request(error):
        if request.is_json:
            return jsonify({"error": "Bad Request", "message": str(error)}), 400
        return render_template("errors/400.html", error=error), 400

    @app.errorhandler(401)
    def unauthorized(error):
        if request.is_json:
            return jsonify({"error": "Unauthorized", "message": "Authentication required."}), 401
        return render_template("errors/401.html", error=error), 401

    @app.errorhandler(403)
    def forbidden(error):
        if request.is_json:
            return jsonify({"error": "Forbidden", "message": "Access denied. Insufficient permissions."}), 403
        return render_template("errors/403.html", error=error), 403

    @app.errorhandler(404)
    def not_found(error):
        if request.is_json:
            return jsonify({"error": "Not Found", "message": "Resource not found."}), 404
        return render_template("errors/404.html", error=error), 404

    @app.errorhandler(500)
    def server_error(error):
        if request.is_json:
            return jsonify({"error": "Internal Server Error", "message": "A server error occurred."}), 500
        return render_template("errors/500.html", error=error), 500


def _run_migrations() -> None:
    """
    Automatic backward-compatible schema migrations for existing SQLite databases.
    Ensures existing databases from Phases 1-5 gain Phase 6 columns without data loss.
    """
    try:
        with db.engine.connect() as conn:
            # Check evidence table
            columns = [row[1] for row in conn.execute(db.text("PRAGMA table_info(evidence)")).fetchall()]
            if columns:
                if "acquisition_method" not in columns:
                    conn.execute(db.text("ALTER TABLE evidence ADD COLUMN acquisition_method VARCHAR(100) DEFAULT 'Logical Forensics Export'"))
                if "acquisition_tool" not in columns:
                    conn.execute(db.text("ALTER TABLE evidence ADD COLUMN acquisition_tool VARCHAR(100) DEFAULT 'ForensicChain Evidence Ingestion Engine'"))
                if "acquisition_timestamp" not in columns:
                    conn.execute(db.text("ALTER TABLE evidence ADD COLUMN acquisition_timestamp DATETIME"))
                if "acquisition_examiner" not in columns:
                    conn.execute(db.text("ALTER TABLE evidence ADD COLUMN acquisition_examiner VARCHAR(100)"))
                if "source_description" not in columns:
                    conn.execute(db.text("ALTER TABLE evidence ADD COLUMN source_description TEXT"))

            # Check investigation_notes table
            columns_notes = [row[1] for row in conn.execute(db.text("PRAGMA table_info(investigation_notes)")).fetchall()]
            if columns_notes:
                if "updated_at" not in columns_notes:
                    conn.execute(db.text("ALTER TABLE investigation_notes ADD COLUMN updated_at DATETIME"))
                if "modified_by" not in columns_notes:
                    conn.execute(db.text("ALTER TABLE investigation_notes ADD COLUMN modified_by VARCHAR(100)"))

            # Check investigation_findings table
            columns_findings = [row[1] for row in conn.execute(db.text("PRAGMA table_info(investigation_findings)")).fetchall()]
            if columns_findings:
                if "finding_type" not in columns_findings:
                    conn.execute(db.text("ALTER TABLE investigation_findings ADD COLUMN finding_type VARCHAR(50) DEFAULT 'observed_fact'"))

            # Phase 7: Check users table
            columns_users = [row[1] for row in conn.execute(db.text("PRAGMA table_info(users)")).fetchall()]
            if columns_users:
                if "must_change_password" not in columns_users:
                    conn.execute(db.text("ALTER TABLE users ADD COLUMN must_change_password BOOLEAN DEFAULT 0"))
                if "password_changed_at" not in columns_users:
                    conn.execute(db.text("ALTER TABLE users ADD COLUMN password_changed_at DATETIME"))
                if "session_token" not in columns_users:
                    conn.execute(db.text("ALTER TABLE users ADD COLUMN session_token VARCHAR(64)"))

            # Phase 7: Check audit_logs table (Tamper-Evident Hash Chain)
            columns_audit = [row[1] for row in conn.execute(db.text("PRAGMA table_info(audit_logs)")).fetchall()]
            if columns_audit:
                if "previous_hash" not in columns_audit:
                    conn.execute(db.text("ALTER TABLE audit_logs ADD COLUMN previous_hash VARCHAR(64) DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'"))
                if "current_hash" not in columns_audit:
                    conn.execute(db.text("ALTER TABLE audit_logs ADD COLUMN current_hash VARCHAR(64) DEFAULT ''"))
                if "resource_type" not in columns_audit:
                    conn.execute(db.text("ALTER TABLE audit_logs ADD COLUMN resource_type VARCHAR(50)"))
                if "resource_id" not in columns_audit:
                    conn.execute(db.text("ALTER TABLE audit_logs ADD COLUMN resource_id VARCHAR(100)"))

            conn.commit()
    except Exception as exc:
        print(f"[MIGRATION WARNING] Automatic migration check: {exc}")


def _seed_database() -> None:
    """
    Populate the database with synthetic test data for demonstration purposes.
    Only seeds if the database is empty to avoid duplicate entries.
    NOTE: All data is entirely fictitious and used for research prototype purposes only.
    """
    from app.models.evidence import Evidence
    from app.models.custody import CustodyEvent
    from app.models.investigation import Investigation
    from datetime import datetime, timedelta
    import random

    # Only seed if no evidence records exist
    if Evidence.query.count() > 0:
        return

    print("[DB] Seeding synthetic test data...")

    # --- Synthetic Investigators ---
    investigators = [
        "Investigator A. Patel",
        "Investigator B. Chen",
        "Investigator C. Rodriguez",
        "Analyst D. Kim",
        "Supervisor E. Thompson",
    ]

    # --- Synthetic Evidence Records ---
    sample_evidence = [
        {
            "evidence_id": "EVD-2024-001",
            "filename": "slack_export_channels.json",
            "file_type": "json",
            "file_size": 2048576,
            "sha256_hash": "a3f4e2d1c5b8a7f6e4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1",
            "source_platform": "Slack",
            "case_id": "CASE-2024-INS-001",
            "status": "verified",
            "uploaded_by": investigators[0],
            "notes": "Slack workspace export from Q3 2024, channels #general, #dev-team, #hr",
        },
        {
            "evidence_id": "EVD-2024-002",
            "filename": "email_archive_suspect.eml",
            "file_type": "eml",
            "file_size": 512000,
            "sha256_hash": "b4g5h3i2j1k0l9m8n7o6p5q4r3s2t1u0v9w8x7y6z5a4b3c2d1e0f9g8h7i6j5k4",
            "source_platform": "Microsoft Outlook",
            "case_id": "CASE-2024-INS-001",
            "status": "under_analysis",
            "uploaded_by": investigators[1],
            "notes": "Email archive from corporate account, flagged for external forwarding",
        },
        {
            "evidence_id": "EVD-2024-003",
            "filename": "teams_chat_log_2024.txt",
            "file_type": "txt",
            "file_size": 102400,
            "sha256_hash": "c5h6i4j3k2l1m0n9o8p7q6r5s4t3u2v1w0x9y8z7a6b5c4d3e2f1g0h9i8j7k6l5",
            "source_platform": "Microsoft Teams",
            "case_id": "CASE-2024-INS-002",
            "status": "verified",
            "uploaded_by": investigators[0],
            "notes": "Teams chat export, filtered for data exfiltration keywords",
        },
        {
            "evidence_id": "EVD-2024-004",
            "filename": "discord_server_dump.json",
            "file_type": "json",
            "file_size": 3145728,
            "sha256_hash": "d6i7j5k4l3m2n1o0p9q8r7s6t5u4v3w2x1y0z9a8b7c6d5e4f3g2h1i0j9k8l7m6",
            "source_platform": "Discord",
            "case_id": "CASE-2024-INS-002",
            "status": "pending",
            "uploaded_by": investigators[2],
            "notes": "Discord server dump from suspected external collaboration channel",
        },
        {
            "evidence_id": "EVD-2024-005",
            "filename": "network_capture_vpn.pcap",
            "file_type": "pcap",
            "file_size": 10485760,
            "sha256_hash": "e7j8k6l5m4n3o2p1q0r9s8t7u6v5w4x3y2z1a0b9c8d7e6f5g4h3i2j1k0l9m8n7",
            "source_platform": "Network Monitor",
            "case_id": "CASE-2024-INS-001",
            "status": "under_analysis",
            "uploaded_by": investigators[3],
            "notes": "Network packet capture showing anomalous VPN activity",
        },
    ]

    base_time = datetime.utcnow() - timedelta(days=14)

    for i, ev_data in enumerate(sample_evidence):
        ev = Evidence(
            evidence_id=ev_data["evidence_id"],
            filename=ev_data["filename"],
            file_type=ev_data["file_type"],
            file_size=ev_data["file_size"],
            sha256_hash=ev_data["sha256_hash"],
            source_platform=ev_data["source_platform"],
            case_id=ev_data["case_id"],
            status=ev_data["status"],
            uploaded_by=ev_data["uploaded_by"],
            notes=ev_data["notes"],
            upload_timestamp=base_time + timedelta(days=i * 2),
            storage_path=f"synthetic/{ev_data['filename']}",
        )
        db.session.add(ev)

    # --- Synthetic Chain-of-Custody Events ---
    custody_events = [
        ("EVD-2024-001", "created",   investigators[0], "Evidence item created and initial hash recorded"),
        ("EVD-2024-001", "accessed",  investigators[1], "Evidence reviewed during preliminary analysis"),
        ("EVD-2024-001", "verified",  investigators[0], "SHA-256 hash verified, integrity confirmed"),
        ("EVD-2024-002", "created",   investigators[1], "Evidence item created from email server export"),
        ("EVD-2024-002", "accessed",  investigators[3], "Evidence accessed for keyword analysis"),
        ("EVD-2024-003", "created",   investigators[0], "Teams log evidence created and catalogued"),
        ("EVD-2024-003", "analysed",  investigators[3], "Completed linguistic and metadata analysis"),
        ("EVD-2024-003", "verified",  investigators[4], "Supervisor verification and sign-off completed"),
        ("EVD-2024-004", "created",   investigators[2], "Discord dump ingested into evidence system"),
        ("EVD-2024-005", "created",   investigators[3], "Network capture uploaded from monitoring system"),
        ("EVD-2024-005", "accessed",  investigators[1], "Packet analysis started — filtering VPN traffic"),
    ]

    for idx, (eid, action, user, detail) in enumerate(custody_events):
        offset_hours = idx * 6 + random.randint(0, 4)
        event = CustodyEvent(
            evidence_id=eid,
            action=action,
            performed_by=user,
            event_detail=detail,
            event_timestamp=base_time + timedelta(hours=offset_hours),
            # Placeholder hash for future blockchain integration
            previous_event_hash="0" * 64,
            event_hash="pending_blockchain_integration",
        )
        db.session.add(event)

    # --- Synthetic Investigations ---
    investigations = [
        {
            "case_id": "CASE-2024-INS-001",
            "title": "Operation Data Shield",
            "description": (
                "Suspected corporate data exfiltration via Slack and email. "
                "Subject employee accessed sensitive IP documentation and forwarded externally."
            ),
            "status": "active",
            "severity": "critical",
            "assigned_to": investigators[0],
            "created_by": investigators[4],
        },
        {
            "case_id": "CASE-2024-INS-002",
            "title": "Operation Phantom Link",
            "description": (
                "Investigation into unauthorized use of personal messaging apps "
                "(Discord) on corporate network for potential competitive intelligence sharing."
            ),
            "status": "active",
            "severity": "high",
            "assigned_to": investigators[2],
            "created_by": investigators[4],
        },
        {
            "case_id": "CASE-2024-INS-003",
            "title": "Operation Ghost Channel",
            "description": (
                "Preliminary investigation into anomalous file access patterns "
                "and after-hours system logins detected by SIEM alerts."
            ),
            "status": "pending",
            "severity": "medium",
            "assigned_to": investigators[1],
            "created_by": investigators[4],
        },
    ]

    for idx, inv_data in enumerate(investigations):
        inv = Investigation(
            case_id=inv_data["case_id"],
            title=inv_data["title"],
            description=inv_data["description"],
            status=inv_data["status"],
            severity=inv_data["severity"],
            assigned_to=inv_data["assigned_to"],
            created_by=inv_data["created_by"],
            created_at=base_time + timedelta(days=idx),
            updated_at=datetime.utcnow(),
        )
        db.session.add(inv)

    db.session.commit()

    db.session.commit()
    print("[DB] Synthetic data seeded successfully.")


def _seed_users() -> None:
    """
    Phase 7: Provision Initial Investigator Accounts with Zero-Trust Security.
    Supports environment-based configuration (INITIAL_ADMIN_USERNAME, INITIAL_ADMIN_PASSWORD).
    Enforces must_change_password on initial credentials.
    """
    import os
    import secrets
    from flask import current_app
    from app.models.user import (
        User,
        CaseAssignment,
        CaseTask,
        CaseActivity,
        ROLE_ADMINISTRATOR,
        ROLE_LEAD_INVESTIGATOR,
        ROLE_FORENSIC_EXAMINER,
        ROLE_AUDITOR,
        ROLE_READ_ONLY_REVIEWER,
    )
    from datetime import datetime, timedelta

    if User.query.count() > 0:
        return

    print("[DB] Provisioning initial investigator accounts with zero-trust controls...")
    base_time = datetime.utcnow() - timedelta(days=7)
    is_testing = current_app and current_app.config.get("TESTING", False)

    # Environment-based administrator provisioning
    admin_username = os.environ.get("INITIAL_ADMIN_USERNAME", "admin")
    admin_password = os.environ.get("INITIAL_ADMIN_PASSWORD")
    if not admin_password:
        if is_testing:
            admin_password = "Admin@Forensic2026!"
        else:
            admin_password = f"Admin{secrets.token_hex(6).upper()}!2026"

    # Seed accounts
    default_users = [
        (admin_username, f"{admin_username}@forensics.local", admin_password, "System Administrator", ROLE_ADMINISTRATOR),
        ("lead_inv", "lead@forensics.local", "Lead@Forensic2026!", "Investigator A. Patel", ROLE_LEAD_INVESTIGATOR),
        ("examiner1", "examiner1@forensics.local", "Exam@Forensic2026!", "Investigator B. Chen", ROLE_FORENSIC_EXAMINER),
        ("auditor1", "auditor1@forensics.local", "Audit@Forensic2026!", "Auditor D. Kim", ROLE_AUDITOR),
        ("reviewer1", "reviewer1@forensics.local", "Review@Forensic2026!", "Supervisor E. Thompson", ROLE_READ_ONLY_REVIEWER),
    ]

    created_user_objs = {}
    for username, email, pwd, fname, role in default_users:
        u = User(
            username=username,
            email=email,
            full_name=fname,
            role=role,
            is_active=True,
            must_change_password=not is_testing,
        )
        u.set_password(pwd)
        db.session.add(u)
        created_user_objs[username] = u
    db.session.commit()

    # Seed initial case assignments
    if created_user_objs.get("lead_inv"):
        lead_u = created_user_objs["lead_inv"]
        exam_u = created_user_objs["examiner1"]
        db.session.add(CaseAssignment(case_id="CASE-2024-INS-001", user_id=lead_u.id, assigned_role="Lead", assigned_by="admin"))
        db.session.add(CaseAssignment(case_id="CASE-2024-INS-001", user_id=exam_u.id, assigned_role="Examiner", assigned_by="lead_inv"))
        db.session.add(CaseAssignment(case_id="CASE-2024-INS-002", user_id=lead_u.id, assigned_role="Lead", assigned_by="admin"))

    # Seed initial collaborative tasks
    sample_tasks = [
        ("CASE-2024-INS-001", "Verify Slack channel message export hashes", "Ensure slack_export_channels.json matches custody ledger SHA-256.", "examiner1", "high", "completed", "lead_inv"),
        ("CASE-2024-INS-001", "Correlate exfiltration URLs against proxy logs", "Cross-reference Wetransfer URLs with network monitor gateway capture.", "examiner1", "critical", "in_progress", "lead_inv"),
        ("CASE-2024-INS-002", "Extract Discord message timeline", "Run artifact extraction on discord_server_dump.json.", "lead_inv", "medium", "pending", "admin"),
    ]
    for cid, t_title, t_desc, t_ass, t_pri, t_stat, t_by in sample_tasks:
        t = CaseTask(
            case_id=cid,
            title=t_title,
            description=t_desc,
            assigned_to=t_ass,
            priority=t_pri,
            status=t_stat,
            created_by=t_by,
            created_at=base_time + timedelta(days=1),
            completed_at=base_time + timedelta(days=2) if t_stat == "completed" else None,
            completed_by=t_ass if t_stat == "completed" else None,
        )
        db.session.add(t)

    db.session.commit()
    print("[DB] Phase 6 investigator accounts and tasks seeded successfully.")


def _seed_ledger() -> None:
    """
    Phase 2: Initialise the cryptographic ledger with a genesis block
    and synthetic custody events for demonstration.
    Only runs if the ledger is empty (block_index = 0 doesn't exist).
    """
    from app.blockchain.ledger import LedgerBlock, CryptoLedger
    from app.models.evidence import Evidence
    from datetime import datetime, timedelta

    # Skip if ledger already has real blocks (index >= 0, not the cache sentinel)
    real_blocks = LedgerBlock.query.filter(LedgerBlock.block_index >= 0).count()
    if real_blocks > 0:
        return

    print("[Ledger] Seeding Phase 2 cryptographic ledger...")

    # Genesis block
    CryptoLedger.initialize_genesis()

    investigators = [
        "Investigator A. Patel",
        "Investigator B. Chen",
        "Investigator C. Rodriguez",
        "Analyst D. Kim",
        "Supervisor E. Thompson",
    ]

    base_time = datetime.utcnow().replace(microsecond=0)
    evidence_items = Evidence.query.order_by(Evidence.upload_timestamp.asc()).all()

    offset_hours = 0
    synthetic_events = []
    for ev in evidence_items:
        synthetic_events += [
            (ev.evidence_id, "created",
             ev.uploaded_by,
             f"Evidence item created. Original filename: {ev.filename}. SHA-256 hash recorded.",
             offset_hours),
            (ev.evidence_id, "accessed",
             investigators[1],
             f"Evidence reviewed during preliminary analysis of case {ev.case_id}.",
             offset_hours + 8),
            (ev.evidence_id, "verified",
             investigators[0],
             f"SHA-256 hash verified against recorded value. Integrity confirmed.",
             offset_hours + 16),
        ]
        offset_hours += 24

    # Add deeper custody events for the first evidence item
    if evidence_items:
        eid = evidence_items[0].evidence_id
        synthetic_events += [
            (eid, "analysed",
             investigators[3],
             "Deep linguistic and metadata analysis completed. Keywords flagged for review.",
             offset_hours),
            (eid, "transferred",
             investigators[4],
             "Evidence package transferred to legal team for review.",
             offset_hours + 6),
            (eid, "report",
             investigators[4],
             "Investigation report generated and signed by supervising investigator.",
             offset_hours + 12),
        ]

    for (eid, action, actor, detail, hours) in synthetic_events:
        ts = base_time - timedelta(days=12) + timedelta(hours=hours)
        CryptoLedger.append_block(
            evidence_id  = eid,
            action       = action,
            performed_by = actor,
            event_detail = detail,
            timestamp    = ts,
        )

    print(f"[Ledger] Seeded genesis + {len(synthetic_events)} blocks successfully.")
