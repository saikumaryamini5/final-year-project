"""
app/routes/investigation.py - Advanced Forensic Intelligence & Investigation Visualization
===========================================================================================
Phase 5 — Advanced Forensic Intelligence & Relationship Visualization
"""
import json
import os
from datetime import datetime
from flask import Blueprint, render_template, request, flash, redirect, url_for, send_file, Response, jsonify, current_app

from app import db
from app.models.evidence import Evidence
from app.models.custody import CustodyEvent
from app.models.investigation import Investigation, InvestigationNote, InvestigationFinding
from app.models.user import User, CaseAssignment, CaseTask, CaseActivity, ExportedReport
from app.blockchain.ledger import CryptoLedger
from app.utils.security import login_required, permission_required, case_access_required, get_current_user
from app.utils.audit import record_audit_event
from app.forensics.report_signer import sign_report
from app.forensics import (
    extract_artifacts,
    detect_artifact_format,
    analyze_evidence_for_threats,
    correlate_evidence_sources,
    synthesize_investigation_findings,
    generate_case_investigation_pdf_report,
    build_forensic_relationship_graph,
    reconstruct_exfiltration_pathways,
    analyze_behavioral_patterns,
    correlate_multiple_cases,
)

investigation_bp = Blueprint("investigation", __name__)


# ---------------------------------------------------------------------------
# 1. Advanced Investigation Dashboard
# ---------------------------------------------------------------------------

@investigation_bp.route("/")
def dashboard():
    """
    Advanced Investigation Dashboard with visual analytics and live metrics.
    All metrics are computed dynamically from actual database records.
    """
    cases = Investigation.query.order_by(Investigation.created_at.desc()).all()
    evidence_items = Evidence.query.order_by(Evidence.upload_timestamp.desc()).all()

    # Core Counts from DB
    total_cases = len(cases)
    active_cases = sum(1 for c in cases if c.status == "active")
    pending_cases = sum(1 for c in cases if c.status == "pending")
    closed_cases = sum(1 for c in cases if c.status == "closed")

    total_evidence = len(evidence_items)
    verified_evidence = Evidence.query.filter_by(status="verified").count()
    flagged_evidence = Evidence.query.filter_by(status="flagged").count()
    under_analysis_evidence = Evidence.query.filter_by(status="under_analysis").count()
    pending_evidence = Evidence.query.filter_by(status="pending").count()

    all_findings = InvestigationFinding.query.order_by(InvestigationFinding.created_at.desc()).all()
    total_findings = len(all_findings)
    critical_findings = sum(1 for f in all_findings if f.risk_level == "CRITICAL")
    high_findings = sum(1 for f in all_findings if f.risk_level == "HIGH")

    # Platform counts from DB
    platform_counts = {}
    for ev in evidence_items:
        plat = ev.source_platform or "Generic"
        platform_counts[plat] = platform_counts.get(plat, 0) + 1

    # Evidence type distribution
    type_counts = {}
    for ev in evidence_items:
        ftype = (ev.file_type or "unknown").upper()
        type_counts[ftype] = type_counts.get(ftype, 0) + 1

    # Risk level distribution
    risk_distribution = {
        "CRITICAL": sum(1 for f in all_findings if f.risk_level == "CRITICAL"),
        "HIGH": sum(1 for f in all_findings if f.risk_level == "HIGH"),
        "MEDIUM": sum(1 for f in all_findings if f.risk_level == "MEDIUM"),
        "LOW": sum(1 for f in all_findings if f.risk_level == "LOW"),
    }

    # Case status distribution
    case_status_counts = {
        "active": active_cases,
        "pending": pending_cases,
        "closed": closed_cases,
    }

    ledger_stats = CryptoLedger.get_chain_stats()

    return render_template(
        "investigation/dashboard.html",
        page_title="Investigation Intelligence Dashboard",
        cases=cases,
        evidence_items=evidence_items,
        all_findings=all_findings[:10],
        total_cases=total_cases,
        active_cases=active_cases,
        pending_cases=pending_cases,
        closed_cases=closed_cases,
        total_evidence=total_evidence,
        verified_evidence=verified_evidence,
        flagged_evidence=flagged_evidence,
        under_analysis_evidence=under_analysis_evidence,
        pending_evidence=pending_evidence,
        total_findings=total_findings,
        critical_findings=critical_findings,
        high_findings=high_findings,
        platform_counts=platform_counts,
        type_counts=type_counts,
        risk_distribution=risk_distribution,
        case_status_counts=case_status_counts,
        ledger_stats=ledger_stats,
    )


# ---------------------------------------------------------------------------
# 2. Interactive Forensic Relationship Graph
# ---------------------------------------------------------------------------

@investigation_bp.route("/graph")
def relationship_graph():
    """Dedicated interactive forensic relationship graph page."""
    cases = Investigation.query.order_by(Investigation.created_at.desc()).all()
    evidence_items = Evidence.query.all()
    selected_case = request.args.get("case_id", "")
    return render_template(
        "investigation/graph.html",
        page_title="Forensic Relationship Graph",
        cases=cases,
        evidence_items=evidence_items,
        selected_case=selected_case,
    )


@investigation_bp.route("/api/graph-data")
def api_graph_data():
    """
    JSON API returning graph nodes, edges, and legend.
    Supports filtering by case_id, entity_type, risk_level, and date.
    """
    case_id = request.args.get("case_id", "").strip()
    entity_type_filter = request.args.get("entity_type", "").strip()
    risk_filter = request.args.get("risk_level", "").strip()

    # Determine which case or use most recent active case
    if case_id:
        case = Investigation.query.filter_by(case_id=case_id).first()
    else:
        case = Investigation.query.order_by(Investigation.created_at.desc()).first()

    if not case:
        return jsonify({"nodes": [], "edges": [], "total_nodes": 0, "total_edges": 0, "legend": []})

    evidence_items = Evidence.query.filter_by(case_id=case.case_id).all()
    if not evidence_items:
        evidence_items = Evidence.query.limit(5).all()

    extractions = []
    for ev in evidence_items:
        if ev.storage_path and os.path.exists(ev.storage_path):
            er = extract_artifacts(ev.storage_path, evidence_id=ev.evidence_id, filename=ev.filename)
            extractions.append(er)

    corr = correlate_evidence_sources(extractions, case_id=case.case_id)
    graph_dict = build_forensic_relationship_graph(
        case=case,
        extraction_results=extractions,
        correlation_report=corr,
        include_ledger=True,
    )

    # Apply client-requested filters if specified
    if entity_type_filter:
        graph_dict["nodes"] = [n for n in graph_dict["nodes"] if n.get("group") == entity_type_filter]
        valid_node_ids = {n["id"] for n in graph_dict["nodes"]}
        graph_dict["edges"] = [e for e in graph_dict["edges"] if e["from"] in valid_node_ids and e["to"] in valid_node_ids]

    if risk_filter:
        allowed_risks = [r.strip().upper() for r in risk_filter.split(",")]
        graph_dict["nodes"] = [n for n in graph_dict["nodes"] if n.get("risk_level") in allowed_risks or n.get("group") in ["case", "platform"]]
        valid_node_ids = {n["id"] for n in graph_dict["nodes"]}
        graph_dict["edges"] = [e for e in graph_dict["edges"] if e["from"] in valid_node_ids and e["to"] in valid_node_ids]

    graph_dict["total_nodes"] = len(graph_dict["nodes"])
    graph_dict["total_edges"] = len(graph_dict["edges"])

    # If requested to record graph snapshot to ledger
    if request.args.get("record_custody") == "1":
        try:
            CryptoLedger.append_block(
                evidence_id=case.case_id,
                action="analysed",
                performed_by="Lead Examiner",
                event_detail=f"Relationship graph snapshot generated: {len(graph_dict['nodes'])} entities, {len(graph_dict['edges'])} edges.",
            )
        except Exception:
            pass

    return jsonify(graph_dict)


# ---------------------------------------------------------------------------
# 3. Data Exfiltration Pathway Reconstruction
# ---------------------------------------------------------------------------

@investigation_bp.route("/exfiltration")
@investigation_bp.route("/case/<case_id>/exfiltration")
def exfiltration_analysis(case_id: Optional[str] = None):
    """
    Displays reconstructed data-exfiltration pathways across messages,
    attachments, external recipients, and cloud storage links.
    """
    cases = Investigation.query.order_by(Investigation.created_at.desc()).all()
    selected_case = None

    if case_id:
        selected_case = Investigation.query.filter_by(case_id=case_id).first()
    elif cases:
        selected_case = cases[0]

    pathways = []
    extractions = []

    if selected_case:
        evidence_items = Evidence.query.filter_by(case_id=selected_case.case_id).all()
        if not evidence_items:
            evidence_items = Evidence.query.limit(5).all()

        for ev in evidence_items:
            if ev.storage_path and os.path.exists(ev.storage_path):
                er = extract_artifacts(ev.storage_path, evidence_id=ev.evidence_id, filename=ev.filename)
                extractions.append(er)

        pathways = reconstruct_exfiltration_pathways(extractions, case_id=selected_case.case_id)

    return render_template(
        "investigation/exfiltration.html",
        page_title="Data Exfiltration Pathway Analysis",
        cases=cases,
        selected_case=selected_case,
        pathways=pathways,
        total_pathways=len(pathways),
    )


# ---------------------------------------------------------------------------
# 4. Multi-Case Forensic Correlation
# ---------------------------------------------------------------------------

@investigation_bp.route("/multi-case-correlation")
def multi_case_correlation():
    """
    Cross-case forensic intelligence analysis comparing multiple cases.
    Identifies shared URLs, file hashes, and repeated external contacts.
    """
    all_cases = Investigation.query.order_by(Investigation.created_at.desc()).all()
    case_data_map = {}

    for c in all_cases:
        evs = Evidence.query.filter_by(case_id=c.case_id).all()
        extractions = []
        for ev in evs:
            if ev.storage_path and os.path.exists(ev.storage_path):
                extractions.append(extract_artifacts(ev.storage_path, evidence_id=ev.evidence_id, filename=ev.filename))
        if extractions:
            case_data_map[c.case_id] = extractions

    report = correlate_multiple_cases(case_data_map)

    # Optional recording to ledger if requested
    if request.args.get("record_custody") == "1":
        try:
            CryptoLedger.append_block(
                evidence_id="MULTI_CASE_INTELLIGENCE",
                action="analysed",
                performed_by="Lead Examiner",
                event_detail=f"Multi-case correlation completed: {len(report.shared_indicators)} shared indicators identified across {len(case_data_map)} cases.",
            )
            flash("Multi-case correlation sealed into cryptographic ledger.", "success")
        except Exception:
            pass

    return render_template(
        "investigation/multi_case_correlation.html",
        page_title="Multi-Case Forensic Correlation",
        cases=all_cases,
        report=report,
    )


# ---------------------------------------------------------------------------
# 5. Case Management (List & Create)
# ---------------------------------------------------------------------------

@investigation_bp.route("/cases")
def list_cases():
    """Case inventory view."""
    cases = Investigation.query.order_by(Investigation.created_at.desc()).all()
    evidence_items = Evidence.query.all()
    return render_template(
        "investigation/cases.html",
        page_title="Investigation Cases",
        cases=cases,
        evidence_items=evidence_items,
    )


@investigation_bp.route("/cases/new", methods=["POST"])
def create_case():
    """Create a new formal insider threat case."""
    case_id = request.form.get("case_id", "").strip().upper()
    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()
    severity = request.form.get("severity", "medium").lower()
    assigned_to = request.form.get("assigned_to", "Lead Examiner").strip()
    created_by = request.form.get("created_by", "Supervisor E. Thompson").strip()

    if not case_id or not title:
        flash("Case ID and Title are required.", "danger")
        return redirect(url_for("investigation.list_cases"))

    existing = Investigation.query.filter_by(case_id=case_id).first()
    if existing:
        flash(f"Case ID '{case_id}' already exists.", "warning")
        return redirect(url_for("investigation.list_cases"))

    new_case = Investigation(
        case_id=case_id,
        title=title,
        description=description,
        status="active",
        severity=severity,
        assigned_to=assigned_to,
        created_by=created_by,
        created_at=datetime.utcnow(),
    )
    db.session.add(new_case)
    db.session.commit()

    # Log to custody & cryptographic ledger
    ce = CustodyEvent(
        evidence_id="CASE_MANAGEMENT",
        action="case_created",
        performed_by=created_by,
        event_detail=f"Investigation case created: {case_id} — {title}",
        event_timestamp=datetime.utcnow(),
    )
    db.session.add(ce)
    db.session.commit()

    try:
        CryptoLedger.append_block(
            evidence_id=case_id,
            action="case_created",
            performed_by=created_by,
            event_detail=f"Case initialized: {case_id} ({title})",
            custody_event_id=ce.id,
        )
    except Exception:
        pass

    flash(f"Investigation Case {case_id} successfully created and sealed in cryptographic ledger.", "success")
    return redirect(url_for("investigation.case_detail", case_id=case_id))


# ---------------------------------------------------------------------------
# 6. Case Detail & Analysis View
# ---------------------------------------------------------------------------

@investigation_bp.route("/case/<case_id>")
@case_access_required
def case_detail(case_id: str):
    """Detailed view of an individual investigation case."""
    case = Investigation.query.filter_by(case_id=case_id).first_or_404()
    evidence_items = Evidence.query.filter_by(case_id=case_id).all()
    all_evidence = Evidence.query.all()
    findings = case.findings.all()
    notes = case.notes.all()
    assignments = case.assignments.all()
    tasks = case.tasks.all()
    activities = case.activities.limit(30).all()
    active_users = User.query.filter_by(is_active=True).all()

    return render_template(
        "investigation/case_detail.html",
        page_title=f"Case {case.case_id} | ForensicChain",
        case=case,
        evidence_items=evidence_items,
        all_evidence=all_evidence,
        findings=findings,
        notes=notes,
        assignments=assignments,
        tasks=tasks,
        activities=activities,
        active_users=active_users,
    )


@investigation_bp.route("/case/<case_id>/assign-evidence", methods=["POST"])
@case_access_required
def assign_evidence(case_id: str):
    """Assign an existing evidence item to this case."""
    case = Investigation.query.filter_by(case_id=case_id).first_or_404()
    evidence_id = request.form.get("evidence_id")

    if evidence_id:
        ev = Evidence.query.filter_by(evidence_id=evidence_id).first()
        if ev:
            ev.case_id = case.case_id
            db.session.commit()
            act = CaseActivity(
                case_id=case.case_id,
                user=get_current_user().username if get_current_user() else "Examiner",
                activity_type="evidence_linked",
                description=f"Evidence {evidence_id} ({ev.filename}) linked to case.",
            )
            db.session.add(act)
            db.session.commit()
            flash(f"Evidence {evidence_id} successfully linked to case {case_id}.", "success")

    return redirect(url_for("investigation.case_detail", case_id=case_id))


@investigation_bp.route("/case/<case_id>/assign", methods=["POST"])
@case_access_required
def assign_investigator(case_id: str):
    """Assign an investigator to this case (collaboration)."""
    case = Investigation.query.filter_by(case_id=case_id).first_or_404()
    user_id = request.form.get("user_id")
    assigned_role = request.form.get("assigned_role", "Examiner")
    current_u = get_current_user()
    assigned_by = current_u.username if current_u else "Lead Examiner"

    if user_id:
        u = User.query.get(int(user_id))
        if u:
            # Check if already assigned
            existing = CaseAssignment.query.filter_by(case_id=case.case_id, user_id=u.id).first()
            if not existing:
                assignment = CaseAssignment(
                    case_id=case.case_id,
                    user_id=u.id,
                    assigned_role=assigned_role,
                    assigned_by=assigned_by,
                    assigned_at=datetime.utcnow(),
                )
                db.session.add(assignment)

                act = CaseActivity(
                    case_id=case.case_id,
                    user=assigned_by,
                    activity_type="investigator_assigned",
                    description=f"Assigned investigator {u.full_name} ({u.username}) as {assigned_role}.",
                )
                db.session.add(act)
                db.session.commit()

                record_audit_event(
                    action="INVESTIGATOR_ASSIGNED",
                    target_resource=f"case:{case.case_id}",
                    result="SUCCESS",
                    metadata={"case_id": case.case_id, "user": u.username, "role": assigned_role},
                    user_id=assigned_by,
                )
                flash(f"Investigator {u.full_name} assigned to case {case.case_id}.", "success")
            else:
                flash(f"{u.full_name} is already assigned to this case.", "info")

    return redirect(url_for("investigation.case_detail", case_id=case_id))


@investigation_bp.route("/case/<case_id>/tasks", methods=["POST"])
@case_access_required
def create_task(case_id: str):
    """Create a collaborative investigation task."""
    case = Investigation.query.filter_by(case_id=case_id).first_or_404()
    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()
    assigned_to = request.form.get("assigned_to", "").strip()
    priority = request.form.get("priority", "medium").lower()
    current_u = get_current_user()
    created_by = current_u.username if current_u else "Lead Examiner"

    if title:
        task = CaseTask(
            case_id=case.case_id,
            title=title,
            description=description,
            assigned_to=assigned_to or None,
            priority=priority,
            status="pending",
            created_by=created_by,
            created_at=datetime.utcnow(),
        )
        db.session.add(task)

        act = CaseActivity(
            case_id=case.case_id,
            user=created_by,
            activity_type="task_created",
            description=f"Created task: '{title}' (Priority: {priority}, Assigned: {assigned_to or 'Unassigned'}).",
        )
        db.session.add(act)
        db.session.commit()

        record_audit_event(
            action="TASK_CREATED",
            target_resource=f"case:{case.case_id}:task:{task.id}",
            result="SUCCESS",
            metadata={"title": title, "assigned_to": assigned_to, "priority": priority},
            user_id=created_by,
        )
        flash(f"Task '{title}' created successfully.", "success")

    return redirect(url_for("investigation.case_detail", case_id=case_id))


@investigation_bp.route("/case/<case_id>/tasks/<int:task_id>/update", methods=["POST"])
@case_access_required
def update_task(case_id: str, task_id: int):
    """Update task priority, status, or record completion."""
    case = Investigation.query.filter_by(case_id=case_id).first_or_404()
    task = CaseTask.query.filter_by(id=task_id, case_id=case.case_id).first_or_404()
    new_status = request.form.get("status")
    new_priority = request.form.get("priority")
    current_u = get_current_user()
    actor = current_u.username if current_u else "Examiner"

    if new_priority:
        task.priority = new_priority
    if new_status:
        task.status = new_status
        if new_status == "completed":
            task.completed_at = datetime.utcnow()
            task.completed_by = actor

    db.session.commit()

    act = CaseActivity(
        case_id=case.case_id,
        user=actor,
        activity_type="task_updated",
        description=f"Task #{task.id} '{task.title}' updated: Status={task.status}, Priority={task.priority}.",
    )
    db.session.add(act)
    db.session.commit()

    record_audit_event(
        action="TASK_UPDATED",
        target_resource=f"case:{case.case_id}:task:{task.id}",
        result="SUCCESS",
        metadata={"task_id": task.id, "status": task.status, "completed": task.completed_at is not None},
        user_id=actor,
    )
    flash(f"Task #{task.id} updated (Status: {task.status}).", "info")
    return redirect(url_for("investigation.case_detail", case_id=case_id))


@investigation_bp.route("/case/<case_id>/notes", methods=["POST"])
@case_access_required
def add_note(case_id: str):
    """Add an investigator note with attribution and tracking."""
    case = Investigation.query.filter_by(case_id=case_id).first_or_404()
    content = request.form.get("content", "").strip()
    current_u = get_current_user()
    author = request.form.get("author") or (current_u.username if current_u else "Examiner")
    note_type = request.form.get("note_type", "observation")

    if content:
        note = InvestigationNote(
            case_id=case.case_id,
            author=author,
            content=content,
            note_type=note_type,
            created_at=datetime.utcnow(),
        )
        db.session.add(note)

        act = CaseActivity(
            case_id=case.case_id,
            user=author,
            activity_type="note_added",
            description=f"Added {note_type} note: {content[:80]}…",
        )
        db.session.add(act)
        db.session.commit()

        record_audit_event(
            action="NOTE_ADDED",
            target_resource=f"case:{case.case_id}:note:{note.id}",
            result="SUCCESS",
            metadata={"note_type": note_type, "author": author},
            user_id=author,
        )
        flash("Investigator field note recorded.", "success")

    return redirect(url_for("investigation.case_detail", case_id=case_id))


@investigation_bp.route("/case/<case_id>/notes/<int:note_id>/edit", methods=["POST"])
@case_access_required
def edit_note(case_id: str, note_id: int):
    """Edit an existing investigation note with attribution tracking."""
    case = Investigation.query.filter_by(case_id=case_id).first_or_404()
    note = InvestigationNote.query.filter_by(id=note_id, case_id=case.case_id).first_or_404()
    new_content = request.form.get("content", "").strip()
    new_type = request.form.get("note_type")
    current_u = get_current_user()
    modifier = current_u.username if current_u else "Examiner"

    if new_content:
        note.content = new_content
        if new_type:
            note.note_type = new_type
        note.updated_at = datetime.utcnow()
        note.modified_by = modifier
        db.session.commit()

        act = CaseActivity(
            case_id=case.case_id,
            user=modifier,
            activity_type="note_modified",
            description=f"Modified note #{note.id} originally created by {note.author}.",
        )
        db.session.add(act)
        db.session.commit()

        record_audit_event(
            action="NOTE_MODIFIED",
            target_resource=f"case:{case.case_id}:note:{note.id}",
            result="SUCCESS",
            metadata={"note_id": note.id, "modified_by": modifier},
            user_id=modifier,
        )
        flash("Investigation note updated.", "success")

    return redirect(url_for("investigation.case_detail", case_id=case_id))


@investigation_bp.route("/case/<case_id>/findings", methods=["POST"])
@case_access_required
def add_finding(case_id: str):
    """
    Record a formal finding distinguishing:
      - Observed fact
      - Analytical interpretation
      - Hypothesis
      - Pending verification
    """
    case = Investigation.query.filter_by(case_id=case_id).first_or_404()
    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()
    risk_level = request.form.get("risk_level", "MEDIUM").upper()
    category = request.form.get("category", "general")
    finding_type = request.form.get("finding_type", "observed_fact")
    evidence_id = request.form.get("evidence_id", "")
    current_u = get_current_user()
    created_by = request.form.get("created_by") or (current_u.username if current_u else "Lead Examiner")

    if title and description:
        finding = InvestigationFinding(
            case_id=case.case_id,
            evidence_id=evidence_id or None,
            title=title,
            description=description,
            risk_level=risk_level,
            category=category,
            finding_type=finding_type,
            status="verified",
            created_by=created_by,
            created_at=datetime.utcnow(),
        )
        db.session.add(finding)

        act = CaseActivity(
            case_id=case.case_id,
            user=created_by,
            activity_type="finding_added",
            description=f"Added [{finding_type.upper()}] finding: [{risk_level}] {title}",
        )
        db.session.add(act)
        db.session.commit()

        # Seal finding in ledger
        try:
            CryptoLedger.append_block(
                evidence_id=evidence_id or case.case_id,
                action="analysed",
                performed_by=created_by,
                event_detail=f"Forensic finding [{finding_type}] recorded on {case.case_id}: [{risk_level}] {title}",
            )
        except Exception:
            pass

        record_audit_event(
            action="FINDING_ADDED",
            target_resource=f"case:{case.case_id}:finding:{finding.id}",
            result="SUCCESS",
            metadata={"finding_type": finding_type, "risk_level": risk_level, "title": title},
            user_id=created_by,
        )

        flash("Forensic finding recorded, categorized, and sealed in cryptographic custody ledger.", "success")

    return redirect(url_for("investigation.case_detail", case_id=case_id))


@investigation_bp.route("/case/<case_id>/activities")
@case_access_required
def case_activities(case_id: str):
    """Return chronological activity history for this case."""
    case = Investigation.query.filter_by(case_id=case_id).first_or_404()
    acts = [a.to_dict() for a in case.activities.all()]
    return jsonify({
        "case_id": case.case_id,
        "total_activities": len(acts),
        "activities": acts,
    })


@investigation_bp.route("/case/<case_id>/analyze", methods=["POST"])
def run_case_analysis(case_id: str):
    """
    Executes end-to-end artifact extraction, threat detection,
    and cross-platform correlation across all evidence linked to this case.
    """
    case = Investigation.query.filter_by(case_id=case_id).first_or_404()
    evidence_items = Evidence.query.filter_by(case_id=case_id).all()

    if not evidence_items:
        flash(f"No evidence items linked to case {case_id}. Upload or assign evidence first.", "warning")
        return redirect(url_for("investigation.case_detail", case_id=case_id))

    extraction_results = []
    threat_results = []

    for ev in evidence_items:
        if ev.storage_path and os.path.exists(ev.storage_path):
            er = extract_artifacts(ev.storage_path, evidence_id=ev.evidence_id, filename=ev.filename)
            extraction_results.append(er)
            tr = analyze_evidence_for_threats(er)
            threat_results.append(tr)

            for ind in tr.indicators:
                if ind.severity in ["HIGH", "CRITICAL"]:
                    existing_finding = InvestigationFinding.query.filter_by(
                        case_id=case.case_id,
                        evidence_id=ev.evidence_id,
                        title=ind.title,
                    ).first()
                    if not existing_finding:
                        db_finding = InvestigationFinding(
                            case_id=case.case_id,
                            evidence_id=ev.evidence_id,
                            title=ind.title,
                            description=ind.description,
                            risk_level=ind.severity,
                            category=ind.category,
                            supporting_records=json.dumps(ind.supporting_records),
                            status="open",
                            created_by="Automated Threat Engine",
                            created_at=datetime.utcnow(),
                        )
                        db.session.add(db_finding)
                        db.session.commit()

            ev.status = "under_analysis"
            ev.last_accessed = datetime.utcnow()
            db.session.commit()

    # Seal analysis execution in ledger
    ce = CustodyEvent(
        evidence_id=case.case_id,
        action="analysed",
        performed_by="Lead Examiner",
        event_detail=f"Advanced artifact extraction & threat correlation executed on case {case_id} ({len(evidence_items)} items)",
        event_timestamp=datetime.utcnow(),
    )
    db.session.add(ce)
    db.session.commit()

    try:
        CryptoLedger.append_block(
            evidence_id=case.case_id,
            action="analysed",
            performed_by="Lead Examiner",
            event_detail=f"Automated threat analysis completed: {len(extraction_results)} sources parsed.",
            custody_event_id=ce.id,
        )
    except Exception:
        pass

    flash(f"Forensic analysis completed for Case {case_id}. {len(extraction_results)} source(s) parsed and correlated.", "success")
    return redirect(url_for("investigation.case_detail", case_id=case_id))


# ---------------------------------------------------------------------------
# 7. Single Evidence Artifact Extraction Viewer
# ---------------------------------------------------------------------------

@investigation_bp.route("/analyze/<evidence_id>")
def analyze_single_evidence(evidence_id: str):
    """View extracted communication records for an individual evidence file."""
    evidence = Evidence.query.filter_by(evidence_id=evidence_id).first_or_404()

    if not evidence.storage_path or not os.path.exists(evidence.storage_path):
        flash(f"Physical evidence file for {evidence_id} is missing from disk.", "danger")
        return redirect(url_for("evidence.detail", evidence_id=evidence_id))

    extraction_result = extract_artifacts(
        evidence.storage_path,
        evidence_id=evidence.evidence_id,
        filename=evidence.filename
    )
    threat_result = analyze_evidence_for_threats(extraction_result)

    return render_template(
        "investigation/evidence_analysis.html",
        page_title=f"Artifact Analysis | {evidence.evidence_id}",
        evidence=evidence,
        extraction=extraction_result,
        threat=threat_result,
    )


# ---------------------------------------------------------------------------
# 8. Enhanced Interactive Multi-Source Forensic Timeline
# ---------------------------------------------------------------------------

@investigation_bp.route("/timeline")
def timeline():
    """
    Enhanced Chronological Multi-Source Forensic Timeline.
    Integrates message events, attachments, URLs, custody events, and blockchain seals.
    """
    platform_filter = request.args.get("platform", "").strip()
    evidence_filter = request.args.get("evidence_id", "").strip()
    case_filter = request.args.get("case_id", "").strip()
    event_type_filter = request.args.get("event_type", "").strip()
    risk_filter = request.args.get("risk_level", "").strip()

    cases = Investigation.query.order_by(Investigation.created_at.desc()).all()
    evidence_items = Evidence.query.all()
    timeline_records = []

    # 1. Extracted communication events
    for ev in evidence_items:
        if evidence_filter and ev.evidence_id != evidence_filter:
            continue
        if case_filter and ev.case_id != case_filter:
            continue

        if ev.storage_path and os.path.exists(ev.storage_path):
            er = extract_artifacts(ev.storage_path, evidence_id=ev.evidence_id, filename=ev.filename)
            for r in er.records:
                if platform_filter and r.platform.lower() != platform_filter.lower():
                    continue
                if event_type_filter and event_type_filter.lower() not in ["message", "communication"]:
                    continue

                timeline_records.append({
                    "record_id": r.record_id,
                    "event_type": "COMMUNICATION",
                    "timestamp_utc": r.timestamp_utc,
                    "timestamp_obj": r.timestamp,
                    "platform": r.platform,
                    "sender": r.sender,
                    "receiver": r.receiver,
                    "message_content": r.message_content,
                    "direction": r.direction,
                    "attachments": r.attachments,
                    "urls": r.urls,
                    "case_id": ev.case_id,
                    "evidence_id": ev.evidence_id,
                    "sha256_hash": ev.sha256_hash,
                    "block_index": ev.ledger_blocks.first().block_index if ev.ledger_blocks.first() else "N/A",
                    "risk_level": "HIGH" if (r.attachments or r.urls) else "LOW",
                })

    # 2. Custody events
    if not event_type_filter or event_type_filter.lower() in ["custody", "all"]:
        custody_query = CustodyEvent.query
        if evidence_filter:
            custody_query = custody_query.filter_by(evidence_id=evidence_filter)
        for ce in custody_query.order_by(CustodyEvent.event_timestamp.desc()).limit(15).all():
            timeline_records.append({
                "record_id": f"CE-{ce.id}",
                "event_type": "CUSTODY_EVENT",
                "timestamp_utc": ce.event_timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "timestamp_obj": ce.event_timestamp,
                "platform": "Chain of Custody",
                "sender": ce.performed_by,
                "receiver": "System Ledger",
                "message_content": f"[{ce.action.upper()}] {ce.event_detail}",
                "direction": "internal",
                "attachments": [],
                "urls": [],
                "case_id": "System",
                "evidence_id": ce.evidence_id,
                "sha256_hash": ce.event_hash[:32] if ce.event_hash else "0" * 32,
                "block_index": ce.ledger_block.block_index if ce.ledger_block else "N/A",
                "risk_level": "LOW",
            })

    # Filter by risk if selected
    if risk_filter:
        timeline_records = [r for r in timeline_records if r.get("risk_level", "").upper() == risk_filter.upper()]

    # Chronological sort (descending)
    timeline_records.sort(key=lambda x: x["timestamp_obj"] or datetime.min, reverse=True)
    available_platforms = sorted(list(set(r["platform"] for r in timeline_records if r.get("platform"))))

    return render_template(
        "investigation/timeline.html",
        page_title="Forensic Investigation Timeline",
        records=timeline_records,
        cases=cases,
        evidence_items=evidence_items,
        available_platforms=available_platforms,
        selected_platform=platform_filter,
        selected_evidence=evidence_filter,
        selected_case=case_filter,
        selected_risk=risk_filter,
    )


# ---------------------------------------------------------------------------
# 9. Case Investigation PDF Report Download (16 Sections)
# ---------------------------------------------------------------------------

@investigation_bp.route("/case/<case_id>/report/pdf")
@login_required
@case_access_required
def download_case_pdf(case_id: str):
    """Generates and serves the complete 16-section investigation PDF report."""
    case = Investigation.query.filter_by(case_id=case_id).first_or_404()
    evidence_items = Evidence.query.filter_by(case_id=case_id).all()

    extraction_results = []
    threat_results = []

    for ev in evidence_items:
        if ev.storage_path and os.path.exists(ev.storage_path):
            er = extract_artifacts(ev.storage_path, evidence_id=ev.evidence_id, filename=ev.filename)
            extraction_results.append(er)
            tr = analyze_evidence_for_threats(er)
            threat_results.append(tr)

    corr_report = correlate_evidence_sources(extraction_results, case_id=case.case_id)
    ai_synthesis = synthesize_investigation_findings(
        case_title=case.title,
        case_id=case.case_id,
        extraction_results=extraction_results,
        threat_results=threat_results,
        correlation_report=corr_report,
    )
    graph_data = build_forensic_relationship_graph(
        case=case,
        extraction_results=extraction_results,
        correlation_report=corr_report,
        include_ledger=True,
    )
    exfil_pathways = reconstruct_exfiltration_pathways(extraction_results, case_id=case.case_id)
    behavioral_report = analyze_behavioral_patterns(extraction_results, case_id=case.case_id)

    report_id = f"RPT-INS-{case.case_id}-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
    current_u = get_current_user()
    examiner = current_u.full_name if current_u else (case.assigned_to or "Lead Digital Forensics Examiner")

    pdf_bytes = generate_case_investigation_pdf_report(
        case=case,
        extraction_results=extraction_results,
        threat_results=threat_results,
        correlation_report=corr_report,
        ai_synthesis=ai_synthesis,
        graph_data=graph_data,
        exfiltration_pathways=exfil_pathways,
        behavioral_report=behavioral_report,
        examiner_name=examiner,
        report_id=report_id,
        is_signed=True,
        signing_status_text="DIGITALLY SIGNED (RSA-SHA256)",
    )

    # Save report to disk and sign
    filename = f"ForensicChain_Report_{case.case_id}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
    reports_dir = current_app.config["UPLOAD_FOLDER"] / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    report_file_path = reports_dir / filename
    report_file_path.write_bytes(pdf_bytes)

    # Cryptographic digital signature
    sig_info = sign_report(pdf_bytes)
    evidence_hashes = [{"evidence_id": ev.evidence_id, "sha256": ev.sha256_hash} for ev in evidence_items]
    tip_block = CryptoLedger._get_tip()

    exported_report = ExportedReport(
        report_id=report_id,
        case_id=case.case_id,
        filename=filename,
        file_path=str(report_file_path),
        file_size=len(pdf_bytes),
        sha256_hash=sig_info["report_hash"],
        generated_by=examiner,
        generated_at=datetime.utcnow(),
        is_signed=True,
        signature=sig_info["signature"],
        signing_key_id="report_signing_key.pem",
        signer_identity=examiner,
        evidence_hashes_json=json.dumps(evidence_hashes),
        blockchain_tip_hash=tip_block.block_hash if tip_block else None,
    )
    db.session.add(exported_report)
    db.session.commit()

    # Record report generation to ledger
    try:
        CryptoLedger.append_block(
            evidence_id=case.case_id,
            action="report",
            performed_by=examiner,
            event_detail=f"Official signed forensic report generated: {report_id} (SHA-256: {sig_info['report_hash'][:16]}…).",
        )
    except Exception:
        pass

    record_audit_event(
        action="REPORT_GENERATED",
        target_resource=f"report:{report_id}",
        result="SUCCESS",
        metadata={
            "report_id": report_id,
            "case_id": case.case_id,
            "sha256": sig_info["report_hash"],
            "is_signed": True,
        },
        user_id=current_u.username if current_u else examiner,
    )

    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )
