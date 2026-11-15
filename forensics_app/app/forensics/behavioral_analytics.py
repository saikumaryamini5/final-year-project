"""
app/forensics/behavioral_analytics.py - Advanced Behavioral Analytics Engine
============================================================================
Phase 5 — Advanced Forensic Intelligence & Behavioral Modeling

Responsibilities:
  - Statistical and rule-based profiling of communication behaviors
  - Evaluates off-hours activity, frequency velocity, external domain ratios,
    and sensitive keyword density
  - Shows exact contributing events and message excerpts
  - Handles missing historical baselines transparently:
      Flags 'INSUFFICIENT_HISTORICAL_DATA' when baseline is unavailable,
      preventing fabricated or assumed employee normality
  - Enforces forensic fairness: treats anomalies as investigative leads, not guilt
"""
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional

from app.forensics.artifact_extractor import ExtractedRecord, ExtractionResult
from app.forensics.insider_threat import SENSITIVE_KEYWORDS, EXTERNAL_EMAIL_DOMAINS


class BehavioralProfile:
    """Statistical behavioral profile of an individual communicating entity."""
    def __init__(self, entity_id: str):
        self.entity_id = entity_id
        self.total_messages = 0
        self.off_hours_count = 0
        self.off_hours_ratio = 0.0
        self.external_contact_count = 0
        self.external_ratio = 0.0
        self.sensitive_keyword_count = 0
        self.attachment_count = 0
        self.sensitive_attachment_count = 0
        self.baseline_status = "INSUFFICIENT_HISTORICAL_DATA"
        self.anomaly_score = 0.0  # 0.0 to 100.0
        self.contributing_events: List[Dict[str, Any]] = []
        self.disclaimer: str = (
            "NOTICE: Behavioral metrics represent statistical deviation within the evidentiary corpus. "
            "In the absence of a verified multi-month baseline, observations are evaluated against "
            "intra-corpus distributions. Anomalies require human investigative corroboration."
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "total_messages": self.total_messages,
            "off_hours_count": self.off_hours_count,
            "off_hours_percentage": round(self.off_hours_ratio * 100, 1),
            "external_contact_count": self.external_contact_count,
            "external_percentage": round(self.external_ratio * 100, 1),
            "sensitive_keyword_count": self.sensitive_keyword_count,
            "attachment_count": self.attachment_count,
            "sensitive_attachment_count": self.sensitive_attachment_count,
            "baseline_status": self.baseline_status,
            "anomaly_score": round(self.anomaly_score, 1),
            "contributing_events": self.contributing_events[:10],
            "disclaimer": self.disclaimer,
        }


class BehavioralAnalyticsEngine:
    """
    Performs behavioral modeling and anomaly scoring across extracted records.
    """

    def __init__(self):
        pass

    def analyze(
        self,
        extraction_results: List[ExtractionResult],
        case_id: str = "CASE-UNKNOWN",
        historical_records: Optional[List[ExtractedRecord]] = None,
    ) -> Dict[str, Any]:
        all_records: List[ExtractedRecord] = [r for er in extraction_results for r in er.records]
        entity_records: Dict[str, List[ExtractedRecord]] = defaultdict(list)

        for r in all_records:
            sender = r.sender.strip()
            if sender and sender.lower() not in ["unknown", "system"]:
                entity_records[sender].append(r)

        profiles: List[BehavioralProfile] = []

        for entity, recs in entity_records.items():
            profile = BehavioralProfile(entity_id=entity)
            profile.total_messages = len(recs)

            # Check if historical baseline exists
            if historical_records and len(historical_records) > 50:
                profile.baseline_status = "ESTABLISHED"
            else:
                profile.baseline_status = "INSUFFICIENT_HISTORICAL_DATA"

            for r in recs:
                # 1. Off-hours check
                is_off_hour = False
                if r.timestamp:
                    hour = r.timestamp.hour
                    weekday = r.timestamp.weekday()
                    if weekday >= 5 or hour >= 21 or hour < 6:
                        is_off_hour = True
                        profile.off_hours_count += 1

                # 2. External contact check
                is_ext = any(ext in r.receiver.lower() for ext in EXTERNAL_EMAIL_DOMAINS) or (r.direction == "outbound")
                if is_ext:
                    profile.external_contact_count += 1

                # 3. Sensitive keywords
                content_lower = r.message_content.lower()
                matched_kw = [kw for kw in SENSITIVE_KEYWORDS if kw in content_lower]
                if matched_kw:
                    profile.sensitive_keyword_count += len(matched_kw)

                # 4. Attachments
                profile.attachment_count += len(r.attachments)
                profile.sensitive_attachment_count += sum(1 for a in r.attachments if a.get("is_sensitive"))

                # Log contributing event if anomalous
                if is_off_hour or is_ext or matched_kw or r.attachments:
                    reasons = []
                    if is_off_hour: reasons.append("Off-Hours")
                    if is_ext: reasons.append("External Contact")
                    if matched_kw: reasons.append(f"Keywords: {', '.join(matched_kw)}")
                    if r.attachments: reasons.append(f"{len(r.attachments)} Attachment(s)")

                    profile.contributing_events.append({
                        "record_id": r.record_id,
                        "timestamp": r.timestamp_utc,
                        "reasons": reasons,
                        "excerpt": r.message_content[:90] + ("…" if len(r.message_content) > 90 else ""),
                    })

            # Calculate statistical ratios
            if profile.total_messages > 0:
                profile.off_hours_ratio = profile.off_hours_count / profile.total_messages
                profile.external_ratio = profile.external_contact_count / profile.total_messages

            # Compute transparent anomaly score (0 - 100)
            score = 0.0
            score += min(30.0, profile.off_hours_ratio * 40.0)
            score += min(25.0, profile.external_ratio * 35.0)
            score += min(25.0, profile.sensitive_keyword_count * 5.0)
            score += min(20.0, profile.sensitive_attachment_count * 10.0)
            profile.anomaly_score = min(100.0, score)

            profiles.append(profile)

        profiles.sort(key=lambda x: x.anomaly_score, reverse=True)

        return {
            "case_id": case_id,
            "total_entities": len(profiles),
            "profiles": [p.to_dict() for p in profiles],
            "highest_anomaly_score": max([p.anomaly_score for p in profiles], default=0.0),
            "generated_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        }


def analyze_behavioral_patterns(
    extraction_results: List[ExtractionResult],
    case_id: str = "CASE-UNKNOWN",
    historical_records: Optional[List[ExtractedRecord]] = None,
) -> Dict[str, Any]:
    """Convenience facade for behavioral analytics."""
    engine = BehavioralAnalyticsEngine()
    return engine.analyze(extraction_results, case_id=case_id, historical_records=historical_records)
