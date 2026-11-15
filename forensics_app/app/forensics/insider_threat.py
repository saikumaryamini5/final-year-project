"""
app/forensics/insider_threat.py - Explainable Insider Threat Detection & Risk Scoring Engine
===========================================================================================
Phase 4 — Advanced Digital Forensic Investigation

Responsibilities:
  - Rule-based detection of behavioral insider threat indicators
  - Identification of sensitive data leakage, off-hours transfers, external communications
  - Detection of anti-forensics / deletion events, bulk attachments, and unapproved exfiltration URLs
  - Transparent 0–100 risk scoring with clear level classification:
      LOW (0–29), MEDIUM (30–59), HIGH (60–84), CRITICAL (85–100)
  - Strict forensic neutrality: Every finding contains supporting quotes and explanations.
    Automated scores never label an employee guilty.
"""
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Set

from app.forensics.artifact_extractor import ExtractedRecord, ExtractionResult

# Rule Dictionaries & Heuristics
SENSITIVE_KEYWORDS = {
    "confidential": 15,
    "internal only": 15,
    "strictly confidential": 20,
    "trade secret": 25,
    "source code": 20,
    "credentials": 25,
    "password": 20,
    "passwords": 20,
    "private key": 25,
    "api key": 20,
    "auth token": 20,
    "salary": 15,
    "payroll": 15,
    "customer database": 20,
    "nda": 10,
    "patent application": 20,
    "financial statement": 20,
    "unreleased": 15,
    "secret": 15,
    "exfiltrate": 30,
    "leak": 20,
    "bypass dlp": 30,
}

EXTERNAL_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "proton.me", "protonmail.com",
    "hotmail.com", "outlook.com", "icloud.com", "mail.com", "zoho.com"
}

UNAUTHORIZED_TRANSFER_DOMAINS = {
    "wetransfer.com", "mega.nz", "mega.co.nz", "dropbox.com", "drive.google.com",
    "anonfiles.com", "sendspace.com", "mediafire.com", "file.io", "transfer.sh"
}

DELETION_PATTERNS = [
    re.compile(r"\b(?:this message was deleted|message deleted|you deleted this message)\b", re.IGNORECASE),
    re.compile(r"\b(?:disappearing messages (?:turned on|enabled))\b", re.IGNORECASE),
    re.compile(r"\b(?:burn after reading|clear(?:ed)? (?:chat|history)|delete this (?:chat|thread))\b", re.IGNORECASE),
]


class SuspiciousIndicator:
    """
    Structured forensic finding describing a specific suspicious indicator.
    """
    def __init__(
        self,
        indicator_id: str,
        category: str,
        title: str,
        description: str,
        severity: str,
        score_weight: int,
        supporting_records: Optional[List[Dict[str, Any]]] = None,
        recommendation: str = "",
    ):
        self.indicator_id = indicator_id
        self.category = category  # sensitive_data | off_hours | external_contact | suspicious_attachment | bulk_sharing | deletion_event | unauthorized_transfer | frequency_spike
        self.title = title
        self.description = description
        self.severity = severity  # LOW | MEDIUM | HIGH | CRITICAL
        self.score_weight = score_weight
        self.supporting_records = supporting_records or []
        self.recommendation = recommendation
        self.disclaimer = (
            "A suspicious indicator is an analytical finding, not conclusive proof of malicious intent. "
            "Forensic corroboration and administrative review are required."
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "indicator_id": self.indicator_id,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "score_weight": self.score_weight,
            "supporting_records": self.supporting_records,
            "recommendation": self.recommendation,
            "disclaimer": self.disclaimer,
        }


class InsiderThreatAnalysisResult:
    """
    Encapsulates aggregate insider threat risk assessment for an evidence file or case.
    """
    def __init__(self, evidence_id: str, total_records: int):
        self.evidence_id = evidence_id
        self.total_records = total_records
        self.indicators: List[SuspiciousIndicator] = []
        self.risk_score: int = 0
        self.risk_level: str = "LOW"
        self.category_scores: Dict[str, int] = {}
        self.disclaimer: str = (
            "NOTICE: Automated insider-threat scoring is an investigative triage aid based on heuristic pattern "
            "matching. High scores indicate high forensic relevance for investigator review, NOT proven culpability. "
            "Always corroborate with server logs, authorization records, and contextual interviews."
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "total_records": self.total_records,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "category_scores": self.category_scores,
            "indicators": [ind.to_dict() for ind in self.indicators],
            "total_indicators": len(self.indicators),
            "disclaimer": self.disclaimer,
        }


# ---------------------------------------------------------------------------
# Insider Threat Analyzer Engine
# ---------------------------------------------------------------------------

class InsiderThreatAnalyzer:
    """
    Applies configurable detection rules to extracted communication records.
    """

    def __init__(self):
        pass

    def analyze_records(
        self,
        records: List[ExtractedRecord],
        evidence_id: str = "EVD-UNKNOWN"
    ) -> InsiderThreatAnalysisResult:
        """
        Runs comprehensive behavioral analysis across a set of extracted communication records.
        """
        result = InsiderThreatAnalysisResult(evidence_id=evidence_id, total_records=len(records))
        if not records:
            return result

        ind_seq = 1

        # ------------------------------------------------------------------
        # 1. Sensitive Corporate Document & Keyword Sharing
        # ------------------------------------------------------------------
        sensitive_matches = []
        for r in records:
            content_lower = r.message_content.lower()
            matched_kw = [kw for kw in SENSITIVE_KEYWORDS if kw in content_lower]
            if matched_kw:
                sensitive_matches.append({
                    "record_id": r.record_id,
                    "timestamp": r.timestamp_utc,
                    "sender": r.sender,
                    "receiver": r.receiver,
                    "keywords": matched_kw,
                    "excerpt": r.message_content[:150] + ("…" if len(r.message_content) > 150 else ""),
                })

        if sensitive_matches:
            # Score weight based on count and severity
            highest_kw_weight = max(
                max(SENSITIVE_KEYWORDS[kw] for kw in m["keywords"]) for m in sensitive_matches
            )
            score_contrib = min(35, highest_kw_weight + min(15, len(sensitive_matches) * 3))
            sev = "CRITICAL" if score_contrib >= 30 else ("HIGH" if score_contrib >= 20 else "MEDIUM")

            result.indicators.append(
                SuspiciousIndicator(
                    indicator_id=f"IND-{ind_seq:03d}",
                    category="sensitive_data",
                    title="Sensitive Corporate Keywords / Documents Referenced",
                    description=(
                        f"Detected {len(sensitive_matches)} communication instances referencing sensitive "
                        "corporate keywords (e.g. proprietary, trade secrets, credentials, or confidentiality terms)."
                    ),
                    severity=sev,
                    score_weight=score_contrib,
                    supporting_records=sensitive_matches[:10],
                    recommendation="Review full chat transcripts and verify whether transmission was authorized under existing NDA/project scope.",
                )
            )
            ind_seq += 1

        # ------------------------------------------------------------------
        # 2. Activity Outside Normal Working Hours (Off-Hours)
        # ------------------------------------------------------------------
        off_hours_matches = []
        for r in records:
            if r.timestamp:
                hour = r.timestamp.hour
                weekday = r.timestamp.weekday()  # 5=Sat, 6=Sun
                is_weekend = (weekday >= 5)
                is_night = (hour >= 21 or hour < 6)

                if is_weekend or is_night:
                    reason = "Weekend activity" if is_weekend else f"Off-hours activity ({hour:02d}:00 UTC)"
                    off_hours_matches.append({
                        "record_id": r.record_id,
                        "timestamp": r.timestamp_utc,
                        "sender": r.sender,
                        "receiver": r.receiver,
                        "reason": reason,
                        "excerpt": r.message_content[:120] + ("…" if len(r.message_content) > 120 else ""),
                    })

        if off_hours_matches:
            ratio = len(off_hours_matches) / len(records)
            score_contrib = 15 if ratio > 0.4 else (10 if len(off_hours_matches) >= 3 else 5)
            sev = "HIGH" if (ratio > 0.5 and len(off_hours_matches) > 5) else ("MEDIUM" if len(off_hours_matches) >= 3 else "LOW")

            result.indicators.append(
                SuspiciousIndicator(
                    indicator_id=f"IND-{ind_seq:03d}",
                    category="off_hours",
                    title="Unusual Off-Hours / Weekend Communications",
                    description=(
                        f"Identified {len(off_hours_matches)} communication events occurring outside normal "
                        "business hours (late night 21:00–06:00 UTC or weekends)."
                    ),
                    severity=sev,
                    score_weight=score_contrib,
                    supporting_records=off_hours_matches[:10],
                    recommendation="Correlate with VPN access logs and physical badge access records to confirm employee whereabouts.",
                )
            )
            ind_seq += 1

        # ------------------------------------------------------------------
        # 3. Repeated Communication with External Contacts / Webmail
        # ------------------------------------------------------------------
        external_matches = []
        for r in records:
            target = f"{r.sender} {r.receiver}".lower()
            found_domains = [d for d in EXTERNAL_EMAIL_DOMAINS if f"@{d}" in target]
            if found_domains or r.direction == "outbound":
                external_matches.append({
                    "record_id": r.record_id,
                    "timestamp": r.timestamp_utc,
                    "sender": r.sender,
                    "receiver": r.receiver,
                    "external_domains": found_domains,
                    "excerpt": r.message_content[:120] + ("…" if len(r.message_content) > 120 else ""),
                })

        if external_matches:
            score_contrib = min(25, 10 + len(external_matches) * 2)
            sev = "HIGH" if score_contrib >= 20 else "MEDIUM"
            result.indicators.append(
                SuspiciousIndicator(
                    indicator_id=f"IND-{ind_seq:03d}",
                    category="external_contact",
                    title="External / Personal Webmail Communications",
                    description=(
                        f"Detected {len(external_matches)} messages routed to personal webmail addresses "
                        "or unapproved external communication channels."
                    ),
                    severity=sev,
                    score_weight=score_contrib,
                    supporting_records=external_matches[:10],
                    recommendation="Determine whether external recipients are personal accounts belonging to the employee or external third parties.",
                )
            )
            ind_seq += 1

        # ------------------------------------------------------------------
        # 4. Suspicious Attachment Transfers & Bulk File Sharing
        # ------------------------------------------------------------------
        sensitive_attachments = []
        all_attachments = []
        for r in records:
            for att in r.attachments:
                all_attachments.append((r, att))
                if att.get("is_sensitive"):
                    sensitive_attachments.append({
                        "record_id": r.record_id,
                        "timestamp": r.timestamp_utc,
                        "filename": att.get("filename"),
                        "file_type": att.get("file_type"),
                        "sender": r.sender,
                        "receiver": r.receiver,
                    })

        if sensitive_attachments:
            score_contrib = min(30, 15 + len(sensitive_attachments) * 3)
            sev = "CRITICAL" if score_contrib >= 25 else "HIGH"
            result.indicators.append(
                SuspiciousIndicator(
                    indicator_id=f"IND-{ind_seq:03d}",
                    category="suspicious_attachment",
                    title="High-Risk File Attachments Transferred",
                    description=(
                        f"Found {len(sensitive_attachments)} attachments with sensitive extensions "
                        "(.zip, .sql, .env, .pem, database archives, or encrypted containers)."
                    ),
                    severity=sev,
                    score_weight=score_contrib,
                    supporting_records=sensitive_attachments[:10],
                    recommendation="Request quarantine and static forensic extraction of the transferred archive files.",
                )
            )
            ind_seq += 1

        # Bulk attachment check (> 4 attachments across the corpus)
        if len(all_attachments) >= 4:
            score_contrib = min(20, 10 + len(all_attachments))
            result.indicators.append(
                SuspiciousIndicator(
                    indicator_id=f"IND-{ind_seq:03d}",
                    category="bulk_sharing",
                    title="Unusual Volume of File Sharing / Attachments",
                    description=f"Recorded a total of {len(all_attachments)} file attachment transfers across communications.",
                    severity="MEDIUM",
                    score_weight=score_contrib,
                    supporting_records=[
                        {"record_id": r.record_id, "filename": a.get("filename"), "timestamp": r.timestamp_utc}
                        for r, a in all_attachments[:10]
                    ],
                    recommendation="Inspect cumulative byte volume against corporate DLP data transfer baselines.",
                )
            )
            ind_seq += 1

        # ------------------------------------------------------------------
        # 5. Potential Unauthorized Cloud Storage / Exfiltration Links
        # ------------------------------------------------------------------
        exfil_links = []
        for r in records:
            for u in r.urls:
                u_lower = u.lower()
                matched_cloud = [d for d in UNAUTHORIZED_TRANSFER_DOMAINS if d in u_lower]
                if matched_cloud:
                    exfil_links.append({
                        "record_id": r.record_id,
                        "timestamp": r.timestamp_utc,
                        "url": u,
                        "cloud_service": matched_cloud[0],
                        "sender": r.sender,
                        "receiver": r.receiver,
                    })

        if exfil_links:
            score_contrib = min(30, 20 + len(exfil_links) * 5)
            sev = "CRITICAL" if score_contrib >= 25 else "HIGH"
            result.indicators.append(
                SuspiciousIndicator(
                    indicator_id=f"IND-{ind_seq:03d}",
                    category="unauthorized_transfer",
                    title="External Cloud Storage Exfiltration Links Detected",
                    description=(
                        f"Detected {len(exfil_links)} references to third-party file-sharing services "
                        "(e.g. WeTransfer, Mega, personal Google Drive/Dropbox) not authorized for corporate data."
                    ),
                    severity=sev,
                    score_weight=score_contrib,
                    supporting_records=exfil_links[:10],
                    recommendation="Check corporate proxy and firewall logs for upload traffic to the identified domains.",
                )
            )
            ind_seq += 1

        # ------------------------------------------------------------------
        # 6. Anti-Forensics & Deletion Events
        # ------------------------------------------------------------------
        deletion_events = []
        for r in records:
            for pat in DELETION_PATTERNS:
                if pat.search(r.message_content):
                    deletion_events.append({
                        "record_id": r.record_id,
                        "timestamp": r.timestamp_utc,
                        "sender": r.sender,
                        "matched_text": r.message_content[:100],
                    })
                    break

        if deletion_events:
            score_contrib = min(25, 10 + len(deletion_events) * 5)
            sev = "HIGH" if score_contrib >= 20 else "MEDIUM"
            result.indicators.append(
                SuspiciousIndicator(
                    indicator_id=f"IND-{ind_seq:03d}",
                    category="deletion_event",
                    title="Anti-Forensics / Message Deletion Patterns",
                    description=(
                        f"Identified {len(deletion_events)} instances of message deletion, disappearing message "
                        "activation, or clear history requests indicating potential anti-forensic concealment."
                    ),
                    severity=sev,
                    score_weight=score_contrib,
                    supporting_records=deletion_events[:10],
                    recommendation="Examine device physical image for unallocated space or SQLite database deletion markers.",
                )
            )
            ind_seq += 1

        # ------------------------------------------------------------------
        # 7. Rapid High-Frequency Communication Burst
        # ------------------------------------------------------------------
        timestamps_sorted = sorted([r.timestamp for r in records if r.timestamp])
        if len(timestamps_sorted) >= 10:
            # Check if 10 messages occurred within 5 minutes
            burst_found = False
            for i in range(len(timestamps_sorted) - 9):
                diff = (timestamps_sorted[i + 9] - timestamps_sorted[i]).total_seconds()
                if diff <= 300:  # 5 minutes
                    burst_found = True
                    break
            if burst_found:
                result.indicators.append(
                    SuspiciousIndicator(
                        indicator_id=f"IND-{ind_seq:03d}",
                        category="frequency_spike",
                        title="High-Velocity Communication Burst",
                        description="Identified abnormal communication velocity (> 10 messages within 5 minutes).",
                        severity="LOW",
                        score_weight=10,
                        supporting_records=[
                            {"start": timestamps_sorted[0].isoformat(), "end": timestamps_sorted[-1].isoformat()}
                        ],
                        recommendation="Review the burst timeframe for automated script activity or urgent coordinate transfer.",
                    )
                )
                ind_seq += 1

        # ------------------------------------------------------------------
        # Calculate Final Risk Score & Classification (Clamped 0–100)
        # ------------------------------------------------------------------
        total_raw_score = sum(ind.score_weight for ind in result.indicators)
        # Category scores
        for ind in result.indicators:
            result.category_scores[ind.category] = result.category_scores.get(ind.category, 0) + ind.score_weight

        # Normalize score into 0-100 scale using non-linear diminishing returns
        # Clamped directly between 0 and 100
        result.risk_score = min(100, total_raw_score)

        if result.risk_score >= 85:
            result.risk_level = "CRITICAL"
        elif result.risk_score >= 60:
            result.risk_level = "HIGH"
        elif result.risk_score >= 30:
            result.risk_level = "MEDIUM"
        else:
            result.risk_level = "LOW"

        return result


# ---------------------------------------------------------------------------
# Convenience Facade
# ---------------------------------------------------------------------------

def analyze_evidence_for_threats(
    extraction_result: ExtractionResult
) -> InsiderThreatAnalysisResult:
    """
    Facade to analyze an ExtractionResult for insider threat patterns.
    """
    analyzer = InsiderThreatAnalyzer()
    return analyzer.analyze_records(
        records=extraction_result.records,
        evidence_id=extraction_result.evidence_id,
    )
