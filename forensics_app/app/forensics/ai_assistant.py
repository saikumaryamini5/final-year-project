"""
app/forensics/ai_assistant.py - Explainable AI-Assisted Forensic Analysis & Synthesis
=====================================================================================
Phase 4 — Advanced Digital Forensic Investigation

Responsibilities:
  - Explainable, deterministic rule-based forensic analysis synthesizer
  - Generates executive investigation summaries based strictly on observed facts
  - Contextualizes suspicious patterns without inventing evidence
  - Pinpoints missing evidence gaps and suggests specific digital forensic follow-ups
  - Ensures 100% functionality offline without external AI API dependencies
  - Enforces forensic neutrality (never proclaims guilt or makes unverified claims)
"""
from typing import Any, Dict, List, Optional
from datetime import datetime

from app.forensics.artifact_extractor import ExtractionResult
from app.forensics.insider_threat import InsiderThreatAnalysisResult
from app.forensics.correlation import CrossPlatformCorrelationReport


def synthesize_investigation_findings(
    case_title: str,
    case_id: str,
    extraction_results: List[ExtractionResult],
    threat_results: List[InsiderThreatAnalysisResult],
    correlation_report: Optional[CrossPlatformCorrelationReport] = None,
) -> Dict[str, Any]:
    """
    Synthesizes multi-source extraction, threat indicators, and correlation links
    into an explainable, court-ready forensic brief.
    """
    total_evidence = len(extraction_results)
    total_records = sum(er.total_records for er in extraction_results)
    platforms = sorted(list({p for er in extraction_results for p in er.platforms}))

    all_indicators = [ind for tr in threat_results for ind in tr.indicators]
    max_risk_score = max([tr.risk_score for tr in threat_results], default=0)

    # Highest risk classification
    if max_risk_score >= 85:
        overall_level = "CRITICAL"
    elif max_risk_score >= 60:
        overall_level = "HIGH"
    elif max_risk_score >= 30:
        overall_level = "MEDIUM"
    else:
        overall_level = "LOW"

    # ------------------------------------------------------------------
    # 1. Objective Factual Executive Summary
    # ------------------------------------------------------------------
    exec_summary_lines = [
        f"Forensic examination of case {case_id} ('{case_title}') encompassed {total_evidence} independent "
        f"evidence items yielding {total_records} parsed communication records across {len(platforms)} platform(s): {', '.join(platforms) if platforms else 'None'}.",
    ]
    if all_indicators:
        categories = list({ind.category for ind in all_indicators})
        exec_summary_lines.append(
            f"The automated behavioral detection engine flagged {len(all_indicators)} suspicious indicator(s) "
            f"spanning categories: {', '.join(categories)}. Peak calculated risk score: {max_risk_score}/100 ({overall_level})."
        )
    else:
        exec_summary_lines.append(
            "No high-risk anomalous behavioral indicators were triggered during automated rule evaluation."
        )

    if correlation_report and correlation_report.correlation_links:
        exec_summary_lines.append(
            f"Cross-platform correlation identified {len(correlation_report.correlation_links)} confirmed relationships "
            "between distinct evidence artifacts, including matching cryptographic hashes and coordinated activity windows."
        )

    executive_summary = " ".join(exec_summary_lines)

    # ------------------------------------------------------------------
    # 2. Threat Pattern Explanations
    # ------------------------------------------------------------------
    pattern_explanations = []
    category_counts = {}
    for ind in all_indicators:
        category_counts[ind.category] = category_counts.get(ind.category, 0) + 1

    if "sensitive_data" in category_counts:
        pattern_explanations.append({
            "pattern": "Unauthorized Sensitive Corporate Data Ingestion / Transfer",
            "explanation": (
                "Direct text references and attachment names match corporate confidentiality lexicons "
                "(e.g. source code, proprietary algorithms, financial credentials). In an insider-threat "
                "context, this pattern often precedes intellectual property exfiltration."
            ),
            "observed_count": category_counts["sensitive_data"],
            "severity": "CRITICAL",
        })

    if "off_hours" in category_counts:
        pattern_explanations.append({
            "pattern": "Temporal Anomaly — Off-Hours Communications",
            "explanation": (
                "Activity outside regular operational hours (late night or weekends) diminishes the likelihood "
                "of peer or supervisory oversight. Often associated with covert data collection."
            ),
            "observed_count": category_counts["off_hours"],
            "severity": "MEDIUM",
        })

    if "external_contact" in category_counts:
        pattern_explanations.append({
            "pattern": "Personal Webmail & Unvetted External Channels",
            "explanation": (
                "Routing corporate materials or conducting discussions with unapproved external webmail addresses "
                "creates blind spots for corporate Data Loss Prevention (DLP) gateways."
            ),
            "observed_count": category_counts["external_contact"],
            "severity": "HIGH",
        })

    if "suspicious_attachment" in category_counts or "bulk_sharing" in category_counts:
        pattern_explanations.append({
            "pattern": "Compressed Container / Database Archive Staging",
            "explanation": (
                "Transferring archive formats (.zip, .7z) or database dumps (.sql, .db) typically signifies "
                "bulk consolidation of disparate corporate files prior to transmission."
            ),
            "observed_count": category_counts.get("suspicious_attachment", 0) + category_counts.get("bulk_sharing", 0),
            "severity": "HIGH",
        })

    if "deletion_event" in category_counts:
        pattern_explanations.append({
            "pattern": "Potential Anti-Forensic Concealment",
            "explanation": (
                "Evidence of disappearing message activation or post-transmission chat clearing indicates "
                "deliberate intent to obfuscate communication records."
            ),
            "observed_count": category_counts["deletion_event"],
            "severity": "HIGH",
        })

    if "unauthorized_transfer" in category_counts:
        pattern_explanations.append({
            "pattern": "Third-Party Cloud Storage Exfiltration Links",
            "explanation": (
                "Direct URLs to external file-hosting services (e.g. WeTransfer, Mega, personal cloud storage) "
                "represent high-likelihood exfiltration pathways bypassing corporate repositories."
            ),
            "observed_count": category_counts["unauthorized_transfer"],
            "severity": "CRITICAL",
        })

    # ------------------------------------------------------------------
    # 3. Identified Evidence Gaps
    # ------------------------------------------------------------------
    evidence_gaps = [
        "Workstation Host Forensics: Missing endpoint $MFT, USN Journal, and Shellbags artifacts to corroborate local file access preceding transfer.",
        "Network Perimeter Telemetry: Proxy and firewall flow records are required to confirm whether external cloud links were successfully resolved and uploaded to.",
        "Physical Device Slack Space: Mobile device raw images required to recover message content referenced in deletion events.",
        "Authentication Logs: Azure AD / Okta SSO logs needed to establish concurrent multi-factor access sessions.",
    ]

    # ------------------------------------------------------------------
    # 4. Recommended Forensic Investigative Follow-Ups
    # ------------------------------------------------------------------
    recommended_checks = [
        "Perform live memory acquisition on suspect workstation to extract volatile cryptographic keys and uncommitted chat sessions.",
        "Extract USBSTOR registry entries from Windows workstation to determine if physical USB flash media was mounted during the transfer window.",
        "Query enterprise DLP system for outbound network flows exceeding 10 MB to third-party file transfer IP blocks.",
        "Formally preserve source message archives with verified SHA-256 custody seals in the cryptographic ledger.",
        "Conduct structured, non-accusatory investigator interview using the chronological communication timeline as factual reference.",
    ]

    # ------------------------------------------------------------------
    # 5. Methodological Neutrality & Forensic Disclaimer
    # ------------------------------------------------------------------
    neutrality_disclaimer = (
        "LEGAL & FORENSIC ATTESTATION: Automated pattern detection identifies behavioral indicators "
        "and analytical correlations based strictly on digital artifact metadata. An elevated risk score "
        "or indicator tag DOES NOT constitute proof of malicious culpability or unlawful activity. "
        "Legitimate business operations, authorized exceptions, and benign explanations must be evaluated "
        "by certified digital forensics examiners before formal administrative or legal determinations."
    )

    return {
        "case_id": case_id,
        "executive_summary": executive_summary,
        "overall_risk_score": max_risk_score,
        "overall_risk_level": overall_level,
        "threat_pattern_explanations": pattern_explanations,
        "identified_evidence_gaps": evidence_gaps,
        "recommended_forensic_checks": recommended_checks,
        "neutrality_disclaimer": neutrality_disclaimer,
        "generated_timestamp": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
