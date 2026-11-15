"""
app/forensics/multi_case_correlation.py - Cross-Case Forensic Intelligence & Correlation Engine
=============================================================================================
Phase 5 — Advanced Forensic Intelligence & Multi-Case Analytics

Responsibilities:
  - Analyzes evidentiary connections spanning multiple separate investigation cases
  - Identifies shared indicators:
      • Common external URLs & exfiltration domains
      • Identical file SHA-256 hashes
      • Repeated external contacts / webmail addresses
      • Overlapping temporal activity windows
  - Generates cross-case confidence metrics without auto-merging cases or falsely assuming a single actor
  - Documents forensic limitations for each correlation
"""
import re
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from app.models.investigation import Investigation
from app.forensics.artifact_extractor import ExtractionResult, ExtractedRecord


class SharedCaseIndicator:
    """Represents a discrete evidentiary indicator linking two or more investigation cases."""
    def __init__(
        self,
        indicator_type: str,  # shared_url | shared_hash | shared_contact | temporal_overlap
        value: str,
        case_ids: List[str],
        evidence_ids: List[str],
        matching_basis: str,
        confidence: str,
        supporting_details: Optional[List[Dict[str, Any]]] = None,
    ):
        self.indicator_type = indicator_type
        self.value = value
        self.case_ids = sorted(list(set(case_ids)))
        self.evidence_ids = sorted(list(set(evidence_ids)))
        self.matching_basis = matching_basis
        self.confidence = confidence.upper()
        self.supporting_details = supporting_details or []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "indicator_type": self.indicator_type,
            "value": self.value,
            "case_ids": self.case_ids,
            "evidence_ids": self.evidence_ids,
            "matching_basis": self.matching_basis,
            "confidence": self.confidence,
            "supporting_details": self.supporting_details,
        }


class MultiCaseCorrelationReport:
    """Encapsulates multi-case intelligence analysis results."""
    def __init__(self):
        self.analyzed_case_ids: List[str] = []
        self.shared_indicators: List[SharedCaseIndicator] = []
        self.correlated_pairs: List[Dict[str, Any]] = []
        self.limitations: List[str] = [
            "Coincidental overlap of public domain names or generic file names does not prove collusion.",
            "Shared IP or cloud hosting may represent multi-tenant commercial infrastructure.",
            "Independent cases must not be merged without administrative and judicial authorization.",
        ]
        self.disclaimer: str = (
            "MULTI-CASE INTELLIGENCE NOTICE: Identification of shared indicators across cases provides "
            "investigative leads. It does not substantiate an organized conspiracy or common actor without "
            "independent identity verification."
        )

    @property
    def total_cases_analyzed(self) -> int:
        return len(self.analyzed_case_ids)

    @property
    def total_shared_indicators(self) -> int:
        return len(self.shared_indicators)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_cases_analyzed": len(self.analyzed_case_ids),
            "analyzed_case_ids": self.analyzed_case_ids,
            "total_shared_indicators": len(self.shared_indicators),
            "shared_indicators": [i.to_dict() for i in self.shared_indicators],
            "correlated_pairs": self.correlated_pairs,
            "limitations": self.limitations,
            "disclaimer": self.disclaimer,
            "generated_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        }


class MultiCaseCorrelator:
    """
    Engine to identify shared forensic indicators across multiple investigation cases.
    """

    def __init__(self):
        pass

    def correlate_cases(
        self,
        case_data_map: Dict[str, List[ExtractionResult]]
    ) -> MultiCaseCorrelationReport:
        report = MultiCaseCorrelationReport()
        report.analyzed_case_ids = sorted(list(case_data_map.keys()))

        if len(report.analyzed_case_ids) < 2:
            return report

        url_map: Dict[str, List[Tuple[str, str, ExtractedRecord]]] = defaultdict(list)
        hash_map: Dict[str, List[Tuple[str, str, Dict[str, Any]]]] = defaultdict(list)
        contact_map: Dict[str, List[Tuple[str, str, ExtractedRecord]]] = defaultdict(list)

        for case_id, extractions in case_data_map.items():
            for er in extractions:
                # Evidence source file hash
                if er.source_sha256:
                    hash_map[er.source_sha256].append((case_id, er.evidence_id, {"type": "source_evidence", "name": er.source_filename}))

                for r in er.records:
                    # URLs from structured list and raw message content
                    all_record_urls = set(r.urls)
                    if r.message_content:
                        found_urls = re.findall(r"https?://[^\s<>\"']+", r.message_content)
                        all_record_urls.update(found_urls)

                    for u in all_record_urls:
                        clean_u = u.strip().rstrip("/?#")
                        if len(clean_u) > 10:
                            url_map[clean_u].append((case_id, er.evidence_id, r))

                    # Attachments hashes
                    for att in r.attachments:
                        h = att.get("sha256")
                        if h:
                            hash_map[h].append((case_id, er.evidence_id, {"type": "attachment", "name": att.get("filename")}))

                    # External contacts
                    for ent in [r.sender, r.receiver]:
                        ent_lower = ent.strip().lower()
                        if "@" in ent_lower and any(d in ent_lower for d in ["@gmail.com", "@yahoo.com", "@proton.me", "@icloud.com"]):
                            contact_map[ent_lower].append((case_id, er.evidence_id, r))

        # 1. Shared URLs across distinct cases
        for u, occurrences in url_map.items():
            cases_involved = sorted(list({c for c, _, _ in occurrences}))
            evs_involved = sorted(list({e for _, e, _ in occurrences}))
            if len(cases_involved) > 1:
                items = [
                    {"case_id": c, "evidence_id": e, "timestamp": r.timestamp_utc, "sender": r.sender}
                    for c, e, r in occurrences[:6]
                ]
                report.shared_indicators.append(
                    SharedCaseIndicator(
                        indicator_type="shared_url",
                        value=u,
                        case_ids=cases_involved,
                        evidence_ids=evs_involved,
                        matching_basis="Exact URL match observed across independent case communications.",
                        confidence="HIGH",
                        supporting_details=items,
                    )
                )

        # 2. Shared Cryptographic Hashes (Definitive artifact link)
        for h, occurrences in hash_map.items():
            cases_involved = sorted(list({c for c, _, _ in occurrences}))
            evs_involved = sorted(list({e for _, e, _ in occurrences}))
            if len(cases_involved) > 1:
                items = [
                    {"case_id": c, "evidence_id": e, "artifact_name": meta.get("name"), "type": meta.get("type")}
                    for c, e, meta in occurrences[:6]
                ]
                report.shared_indicators.append(
                    SharedCaseIndicator(
                        indicator_type="shared_hash",
                        value=h,
                        case_ids=cases_involved,
                        evidence_ids=evs_involved,
                        matching_basis=f"Identical SHA-256 hash ({h[:16]}…) confirmed in files across distinct cases.",
                        confidence="HIGH",
                        supporting_details=items,
                    )
                )

        # 3. Repeated External Contacts
        for contact, occurrences in contact_map.items():
            cases_involved = sorted(list({c for c, _, _ in occurrences}))
            evs_involved = sorted(list({e for _, e, _ in occurrences}))
            if len(cases_involved) > 1:
                items = [
                    {"case_id": c, "evidence_id": e, "timestamp": r.timestamp_utc, "platform": r.platform}
                    for c, e, r in occurrences[:6]
                ]
                report.shared_indicators.append(
                    SharedCaseIndicator(
                        indicator_type="common_contact",
                        value=contact,
                        case_ids=cases_involved,
                        evidence_ids=evs_involved,
                        matching_basis=f"External identity '{contact}' communicates with subjects across different cases.",
                        confidence="HIGH",
                        supporting_details=items,
                    )
                )

        # Pairwise connection summary
        pair_counts: Dict[Tuple[str, str], int] = defaultdict(int)
        for ind in report.shared_indicators:
            for i in range(len(ind.case_ids)):
                for j in range(i + 1, len(ind.case_ids)):
                    pair = (ind.case_ids[i], ind.case_ids[j])
                    pair_counts[pair] += 1

        for (c1, c2), count in pair_counts.items():
            report.correlated_pairs.append({
                "case_a": c1,
                "case_b": c2,
                "shared_indicator_count": count,
                "relationship_strength": "STRONG" if count >= 3 else ("MODERATE" if count >= 2 else "WEAK"),
            })

        return report


def correlate_multiple_cases(
    case_data_map: Dict[str, List[ExtractionResult]]
) -> MultiCaseCorrelationReport:
    """Convenience facade for cross-case correlation."""
    correlator = MultiCaseCorrelator()
    return correlator.correlate_cases(case_data_map)
