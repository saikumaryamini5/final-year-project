"""
app/routes/blockchain.py - Blockchain Ledger Dashboard Routes
=============================================================
Phase 2 — Cryptographic Chain-of-Custody Ledger

Routes:
  GET  /blockchain/           — Ledger dashboard (block list, stats)
  POST /blockchain/verify     — Trigger full ledger integrity verification
  GET  /blockchain/block/<n>  — Single block detail view
  POST /blockchain/test/tamper — Inject synthetic tamper for demo/testing
  POST /blockchain/test/reset  — Reset tamper test to clean state
"""
import json
from datetime import datetime
from flask import (
    Blueprint, render_template, request,
    redirect, url_for, flash, jsonify
)
from app import db
from app.blockchain.ledger import LedgerBlock, CryptoLedger
from app.utils.security import login_required

blockchain_bp = Blueprint("blockchain", __name__)


# ---------------------------------------------------------------------------
# Ledger Dashboard
# ---------------------------------------------------------------------------

@blockchain_bp.route("/")
@login_required
def ledger_dashboard():
    """
    Main blockchain / chain-of-custody ledger dashboard.
    Shows block list, chain statistics, and latest verification status.
    Uses safe pagination without calling len() on QueryPagination objects.
    """
    stats = CryptoLedger.get_chain_stats()

    # Safe page parameter handling
    try:
        page = request.args.get("page", 1, type=int)
        if page is None or page < 1:
            page = 1
    except (TypeError, ValueError):
        page = 1

    # Safe per_page parameter handling
    allowed_per_page = [10, 20, 25, 50, 100]
    try:
        per_page = request.args.get("per_page", 20, type=int)
        if per_page not in allowed_per_page:
            per_page = 20
    except (TypeError, ValueError):
        per_page = 20

    # Paginate blocks (newest first for display, but chain links are asc)
    blocks_paginated = (
        LedgerBlock.query
        .filter(LedgerBlock.block_index >= 0)
        .order_by(LedgerBlock.block_index.desc())
        .paginate(page=page, per_page=per_page, error_out=False)
    )

    blocks = blocks_paginated.items
    total_blocks = blocks_paginated.total

    # Retrieve last verification result from session/db if available
    last_verify = _get_last_verification_cache()

    return render_template(
        "blockchain/dashboard.html",
        page_title      = "Blockchain Ledger",
        stats           = stats,
        blocks          = blocks,
        pagination      = blocks_paginated,
        total_blocks    = total_blocks,
        last_verify     = last_verify,
        current_per_page= per_page,
    )


# ---------------------------------------------------------------------------
# Ledger Verification
# ---------------------------------------------------------------------------

@blockchain_bp.route("/verify", methods=["POST"])
@login_required
def verify_ledger():
    """
    Trigger a full cryptographic integrity verification of the ledger.
    Returns JSON for AJAX calls or redirects for form submissions.
    """
    result = CryptoLedger.verify_ledger()

    # Cache result in a simple DB record for dashboard display
    _store_verification_cache(result.to_dict())

    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return jsonify(result.to_dict()), 200

    if result.is_valid:
        flash(f"✓ {result.summary}", "success")
    else:
        flash(f"⚠ {result.summary}", "danger")

    return redirect(url_for("blockchain.ledger_dashboard"))


@blockchain_bp.route("/verify-evidence/<evidence_id>")
@login_required
def verify_evidence_chain(evidence_id: str):
    """Phase 7: Return evidence-specific custody chain verification result."""
    res = CryptoLedger.verify_evidence_custody_chain(evidence_id)
    return jsonify(res)


@blockchain_bp.route("/export-verification")
@login_required
def export_verification():
    """Phase 7: Export complete blockchain verification results."""
    res = CryptoLedger.export_ledger_verification_report()
    return jsonify(res)


# ---------------------------------------------------------------------------
# Single Block Detail
# ---------------------------------------------------------------------------

@blockchain_bp.route("/block/<int:block_index>")
@login_required
def block_detail(block_index: int):
    """Detail view for a single ledger block including raw payload hash."""
    block = LedgerBlock.query.filter_by(block_index=block_index).first_or_404()

    # Recompute hash live for display (never stored — just shown to investigator)
    recomputed_hash = block.compute_hash()
    hash_valid = (recomputed_hash == block.block_hash)

    # Previous block (for chain link display)
    prev_block = LedgerBlock.query.filter_by(block_index=block_index - 1).first()
    next_block = LedgerBlock.query.filter_by(block_index=block_index + 1).first()

    # Reconstruct the canonical payload JSON that was hashed
    import json as _json
    canonical_payload = _json.dumps({
        "block_index":  block.block_index,
        "timestamp":    block.timestamp.isoformat(),
        "evidence_id":  block.evidence_id,
        "action":       block.action,
        "performed_by": block.performed_by,
        "event_detail": block.event_detail or "",
        "previous_hash": block.previous_hash,
    }, sort_keys=True, indent=2)

    return render_template(
        "blockchain/block_detail.html",
        page_title       = f"Block #{block_index}",
        block            = block,
        prev_block       = prev_block,
        next_block       = next_block,
        recomputed_hash  = recomputed_hash,
        hash_valid       = hash_valid,
        canonical_payload= canonical_payload,
    )


# ---------------------------------------------------------------------------
# Tamper-Testing Routes (Demonstration / Research Only)
# ---------------------------------------------------------------------------

@blockchain_bp.route("/test/tamper", methods=["POST"])
def tamper_test_inject():
    """
    RESEARCH / TESTING ONLY:
    Inject a synthetic tamper into the ledger to demonstrate tamper detection.

    Modifies a mid-chain block's event_detail WITHOUT recomputing its hash,
    simulating what would happen if someone directly edited the database.

    After calling this endpoint, run /blockchain/verify to see detection.

    WARNING: This permanently alters the test database row.
    Use /test/reset to restore the unmodified data.
    """
    tamper_type = request.form.get("tamper_type", "modify_data")

    # Find a non-genesis block to tamper with
    target = (
        LedgerBlock.query
        .filter(LedgerBlock.block_index > 1)   # Leave genesis and block 1 clean
        .order_by(LedgerBlock.block_index.asc())
        .first()
    )

    if target is None:
        flash("No blocks available to tamper (need at least 3 blocks).", "warning")
        return redirect(url_for("blockchain.ledger_dashboard"))

    original_detail  = target.event_detail
    original_prev    = target.previous_hash

    if tamper_type == "modify_data":
        # Modify the event detail without updating the stored hash
        target.event_detail = (
            "[TAMPERED] This block's data was modified directly in the database "
            "without recomputing its hash. The hash check will detect this."
        )
        target.is_tampered = False   # Reset flag so verifier shows fresh detection
        db.session.commit()
        flash(
            f"[TEST] Block #{target.block_index} data has been tampered "
            "(event_detail modified, hash NOT updated). "
            "Run 'Verify Ledger' to detect the tampering.",
            "warning"
        )

    elif tamper_type == "modify_prev_hash":
        # Corrupt the previous_hash link without changing anything else
        target.previous_hash = "d" * 64   # Obviously wrong hash
        target.is_tampered   = False
        db.session.commit()
        flash(
            f"[TEST] Block #{target.block_index} previous_hash has been corrupted. "
            "Run 'Verify Ledger' to detect the broken chain link.",
            "warning"
        )

    elif tamper_type == "delete_block":
        # Delete the target block to create an index gap
        idx = target.block_index
        db.session.delete(target)
        db.session.commit()
        flash(
            f"[TEST] Block #{idx} has been deleted from the ledger. "
            "Run 'Verify Ledger' to detect the missing block (index gap).",
            "warning"
        )

    else:
        flash(f"Unknown tamper type: {tamper_type}", "danger")

    return redirect(url_for("blockchain.ledger_dashboard"))


@blockchain_bp.route("/test/reset", methods=["POST"])
def tamper_test_reset():
    """
    RESEARCH / TESTING ONLY:
    Delete all ledger blocks and re-seed the ledger with clean synthetic data.
    This resets the tamper demonstration back to a verifiable state.
    """
    try:
        LedgerBlock.query.delete()
        db.session.commit()
        # Re-seed genesis + synthetic blocks
        _seed_demo_ledger()
        flash(
            "Ledger reset complete. Genesis block and synthetic blocks re-seeded. "
            "Run 'Verify Ledger' to confirm integrity.",
            "success"
        )
    except Exception as exc:
        db.session.rollback()
        flash(f"Reset failed: {exc}", "danger")

    return redirect(url_for("blockchain.ledger_dashboard"))


# ---------------------------------------------------------------------------
# API: Block list as JSON (for future integration)
# ---------------------------------------------------------------------------

@blockchain_bp.route("/api/blocks")
def api_blocks():
    """Return all ledger blocks as JSON (for future Hyperledger Fabric bridge)."""
    blocks = (
        LedgerBlock.query
        .filter(LedgerBlock.block_index >= 0)
        .order_by(LedgerBlock.block_index.asc())
        .all()
    )
    return jsonify([b.to_dict() for b in blocks]), 200


@blockchain_bp.route("/api/stats")
def api_stats():
    """Return ledger chain statistics as JSON."""
    return jsonify(CryptoLedger.get_chain_stats()), 200


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

# In-process cache for the latest verification result
_LAST_VERIFICATION_CACHE = None


def _store_verification_cache(result_dict: dict):
    """Store the latest verification result in memory."""
    global _LAST_VERIFICATION_CACHE
    _LAST_VERIFICATION_CACHE = result_dict


def _get_last_verification_cache() -> dict | None:
    """Retrieve the latest verification result from cache."""
    return _LAST_VERIFICATION_CACHE


def _seed_demo_ledger():
    """
    Seed the ledger with a genesis block and synthetic custody events
    for demonstration and testing purposes.
    NOTE: All data is entirely fictitious.
    """
    from datetime import timedelta
    from app.models.evidence import Evidence

    # Genesis block
    CryptoLedger.initialize_genesis()

    # Build synthetic events from existing evidence records
    evidence_items = Evidence.query.order_by(Evidence.upload_timestamp.asc()).all()
    investigators = [
        "Investigator A. Patel",
        "Investigator B. Chen",
        "Investigator C. Rodriguez",
        "Analyst D. Kim",
        "Supervisor E. Thompson",
    ]

    base_time = datetime.utcnow().replace(microsecond=0) - timedelta(days=12)
    offset_hours = 0

    synthetic_events = []
    for ev in evidence_items:
        synthetic_events += [
            (ev.evidence_id, "created",
             ev.uploaded_by,
             f"Evidence item created. Original filename: {ev.filename}. SHA-256 recorded.",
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

    # Add some analysis and transfer events
    if evidence_items:
        eid = evidence_items[0].evidence_id
        synthetic_events += [
            (eid, "analysed",
             investigators[3],
             "Deep linguistic and metadata analysis completed. Keywords flagged.",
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
        ts = base_time + timedelta(hours=hours)
        CryptoLedger.append_block(
            evidence_id  = eid,
            action       = action,
            performed_by = actor,
            event_detail = detail,
            timestamp    = ts,
        )
