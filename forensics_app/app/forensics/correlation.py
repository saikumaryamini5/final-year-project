"""
app/forensics/correlation.py - Cross-Platform Forensic Correlation Engine
========================================================================
Phase 4 — Advanced Digital Forensic Investigation

Responsibilities:
  - Multi-source correlation across WhatsApp, Telegram, Email, and File Records
  - Temporal clustering (actions occurring across channels within close time windows)
  - Shared attachment filenames, matching SHA-256 hashes, and common exfiltration URLs
  - Repeated external contact / identifier correlation
  - Communication sequencing across independent evidence sources
"""
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple

from app.forensics.artifact_extractor import ExtractedRecord, ExtractionResult


class CorrelationLink:
    """
    Represents an analytical relationship discovered between two or more disparate evidence sources.
    """
    def __init__(
        self,
        link_id: str,
        link_type: str,
        title: str,
        description: str,
        confidence: str,
        platforms: List[str],
        evidence_ids: List[str],
        supporting_items: Optional[List[Dict[str, Any]]] = None,
    ):
        self.link_id = link_id
        self.link_type = link_type  # temporal_cluster | shared_hash | shared_filename | matching_url | repeated_contact
        self.title = title
        self.description = description
        self.confidence = confidence  # HIGH | MEDIUM | LOW
        self.platforms = sorted(list(set(platforms)))
        self.evidence_ids = sorted(list(set(evidence_ids)))
        self.supporting_items = supporting_items or []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "link_id": self.link_id,
            "link_type": self.link_type,
            "title": self.title,
            "description": self.description,
            "confidence": self.confidence,
            "platforms": self.platforms,
            "evidence_ids": self.evidence_ids,
            "supporting_items": self.supporting_items,
        }


class CrossPlatformCorrelationReport:
    """
    Encapsulates all multi-evidence correlation findings for an investigation case.
    """
    def __init__(self, case_id: str):
        self.case_id = case_id
        self.evidence_ids: List[str] = []
        self.platforms: List[str] = []
        self.total_records_analyzed: int = 0
        self.correlation_links: List[CorrelationLink] = []
        self.shared_entities: List[Dict[str, Any]] = []
        self.temporal_clusters: List[Dict[str, Any]] = []

    @property
    def total_correlations(self) -> int:
        return len(self.correlation_links)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "case_id": self.case_id,
            "evidence_ids": self.evidence_ids,
            "platforms": self.platforms,
            "total_records_analyzed": self.total_records_analyzed,
            "correlation_links": [link.to_dict() for link in self.correlation_links],
            "total_correlations": len(self.correlation_links),
            "shared_entities": self.shared_entities,
            "temporal_clusters": self.temporal_clusters,
        }


# ---------------------------------------------------------------------------
# Correlation Engine
# ---------------------------------------------------------------------------

class CrossPlatformCorrelator:
    """
    Analyzes multiple ExtractionResult objects to identify cross-platform relationships.
    """

    def __init__(self, window_minutes: int = 30):
        self.window_minutes = window_minutes

    def correlate(
        self,
        extraction_results: List[ExtractionResult],
        case_id: str = "CASE-CROSS-PLATFORM"
    ) -> CrossPlatformCorrelationReport:
        report = CrossPlatformCorrelationReport(case_id=case_id)
        if not extraction_results:
            return report

        # Flatten records with evidence source metadata
        all_records: List[ExtractedRecord] = []
        for er in extraction_results:
            report.evidence_ids.append(er.evidence_id)
            report.platforms.extend(er.platforms)
            all_records.extend(er.records)

        report.evidence_ids = sorted(list(set(report.evidence_ids)))
        report.platforms = sorted(list(set(report.platforms)))
        report.total_records_analyzed = len(all_records)

        link_seq = 1

        # ------------------------------------------------------------------
        # 1. Matching URLs & Exfiltration Domains across platforms
        # ------------------------------------------------------------------
        url_to_records: Dict[str, List[ExtractedRecord]] = defaultdict(list)
        for r in all_records:
            for u in r.urls:
                cleaned_u = u.strip().rstrip("/?#").lower()
                if len(cleaned_u) > 10:  # ignore trivial urls
                    url_to_records[cleaned_u].append(r)

        for u, recs in url_to_records.items():
            platforms_involved = set(r.platform for r in recs)
            evs_involved = set(r.evidence_id for r in recs)
            if len(platforms_involved) > 1 or len(evs_involved) > 1:
                items = [
                    {
                        "record_id": r.record_id,
                        "platform": r.platform,
                        "evidence_id": r.evidence_id,
                        "sender": r.sender,
                        "timestamp": r.timestamp_utc,
                    }
                    for r in recs
                ]
                report.correlation_links.append(
                    CorrelationLink(
                        link_id=f"CORR-{link_seq:03d}",
                        link_type="matching_url",
                        title=f"Shared URL Referenced Across Platforms: {u[:40]}…",
                        description=(
                            f"The URL '{u}' was observed in {len(recs)} messages spanning "
                            f"{len(platforms_involved)} platforms ({', '.join(platforms_involved)})."
                        ),
                        confidence="HIGH",
                        platforms=list(platforms_involved),
                        evidence_ids=list(evs_involved),
                        supporting_items=items,
                    )
                )
                link_seq += 1

        # ------------------------------------------------------------------
        # 2. Shared Attachment Filenames & Hashes
        # ------------------------------------------------------------------
        filename_to_records: Dict[str, List[Tuple[ExtractedRecord, Dict[str, Any]]]] = defaultdict(list)
        hash_to_records: Dict[str, List[Tuple[ExtractedRecord, Dict[str, Any]]]] = defaultdict(list)

        for r in all_records:
            for att in r.attachments:
                fn = att.get("filename")
                if fn and len(fn) > 3 and fn != "photo.jpg":
                    filename_to_records[fn.lower()].append((r, att))
                h = att.get("sha256")
                if h:
                    hash_to_records[h].append((r, att))

        # Check matching SHA-256 (Definitive 100% correlation)
        for h, matches in hash_to_records.items():
            platforms_involved = set(r.platform for r, _ in matches)
            evs_involved = set(r.evidence_id for r, _ in matches)
            if len(platforms_involved) > 1 or len(evs_involved) > 1:
                items = [
                    {
                        "record_id": r.record_id,
                        "platform": r.platform,
                        "evidence_id": r.evidence_id,
                        "filename": att.get("filename"),
                        "timestamp": r.timestamp_utc,
                    }
                    for r, att in matches
                ]
                report.correlation_links.append(
                    CorrelationLink(
                        link_id=f"CORR-{link_seq:03d}",
                        link_type="shared_hash",
                        title=f"Identical File Hash Across Sources (SHA-256: {h[:16]}…)",
                        description=(
                            f"Exact cryptographic SHA-256 match found in {len(matches)} artifacts across "
                            f"{', '.join(platforms_involved)}. Confirms transmission of identical data."
                        ),
                        confidence="HIGH",
                        platforms=list(platforms_involved),
                        evidence_ids=list(evs_involved),
                        supporting_items=items,
                    )
                )
                link_seq += 1

        # Check matching filenames
        for fn, matches in filename_to_records.items():
            platforms_involved = set(r.platform for r, _ in matches)
            evs_involved = set(r.evidence_id for r, _ in matches)
            if (len(platforms_involved) > 1 or len(evs_involved) > 1) and not any(l.link_type == "shared_hash" and fn in l.title.lower() for l in report.correlation_links):
                items = [
                    {
                        "record_id": r.record_id,
                        "platform": r.platform,
                        "evidence_id": r.evidence_id,
                        "sender": r.sender,
                        "timestamp": r.timestamp_utc,
                    }
                    for r, _ in matches
                ]
                report.correlation_links.append(
                    CorrelationLink(
                        link_id=f"CORR-{link_seq:03d}",
                        link_type="shared_filename",
                        title=f"Common Attachment Name Referenced Across Sources: '{fn}'",
                        description=(
                            f"Attachment '{fn}' was transferred or mentioned across "
                            f"{len(platforms_involved)} distinct communication channels ({', '.join(platforms_involved)})."
                        ),
                        confidence="MEDIUM",
                        platforms=list(platforms_involved),
                        evidence_ids=list(evs_involved),
                        supporting_items=items,
                    )
                )
                link_seq += 1

        # ------------------------------------------------------------------
        # 3. Repeated External Contacts Across Platforms
        # ------------------------------------------------------------------
        contact_to_records: Dict[str, List[ExtractedRecord]] = defaultdict(list)
        for r in all_records:
            for entity in [r.sender, r.receiver]:
                clean_ent = entity.strip().lower()
                if clean_ent and clean_ent not in ["unknown", "group/chat", "all", "system", "general"]:
                    contact_to_records[clean_ent].append(r)

        for ent, recs in contact_to_records.items():
            platforms_involved = set(r.platform for r in recs)
            evs_involved = set(r.evidence_id for r in recs)
            if len(platforms_involved) > 1:
                items = [
                    {
                        "record_id": r.record_id,
                        "platform": r.platform,
                        "timestamp": r.timestamp_utc,
                        "role": "Sender" if r.sender.lower() == ent else "Receiver",
                    }
                    for r in recs[:6]
                ]
                report.correlation_links.append(
                    CorrelationLink(
                        link_id=f"CORR-{link_seq:03d}",
                        link_type="repeated_contact",
                        title=f"Common Entity Across Channels: '{ent}'",
                        description=(
                            f"Identity '{ent}' participates in communications on {len(platforms_involved)} platforms "
                            f"({', '.join(platforms_involved)}) with a total of {len(recs)} message interactions."
                        ),
                        confidence="HIGH" if "@" in ent else "MEDIUM",
                        platforms=list(platforms_involved),
                        evidence_ids=list(evs_involved),
                        supporting_items=items,
                    )
                )
                link_seq += 1

        # ------------------------------------------------------------------
        # 4. Temporal Clustering (Cross-Platform Events within 30 min window)
        # ------------------------------------------------------------------
        dated_records = [r for r in all_records if r.timestamp]
        dated_records.sort(key=lambda x: x.timestamp)

        clusters: List[List[ExtractedRecord]] = []
        current_cluster: List[ExtractedRecord] = []

        for r in dated_records:
            if not current_cluster:
                current_cluster.append(r)
            else:
                diff = (r.timestamp - current_cluster[-1].timestamp).total_seconds() / 60.0
                if diff <= self.window_minutes:
                    current_cluster.append(r)
                else:
                    if len(set(x.platform for x in current_cluster)) > 1:
                        clusters.append(current_cluster)
                    current_cluster = [r]

        if current_cluster and len(set(x.platform for x in current_cluster)) > 1:
            clusters.append(current_cluster)

        for idx, cl in enumerate(clusters[:5], 1):
            plat_set = set(x.platform for x in cl)
            ev_set = set(x.evidence_id for x in cl)
            start_ts = min(x.timestamp for x in cl).strftime("%Y-%m-%d %H:%M:%S UTC")
            end_ts = max(x.timestamp for x in cl).strftime("%Y-%m-%d %H:%M:%S UTC")

            items = [
                {
                    "record_id": x.record_id,
                    "platform": x.platform,
                    "sender": x.sender,
                    "timestamp": x.timestamp_utc,
                    "summary": x.message_content[:80] + ("…" if len(x.message_content) > 80 else ""),
                }
                for x in cl
            ]

            report.temporal_clusters.append({
                "cluster_id": f"CLUSTER-{idx:02d}",
                "start": start_ts,
                "end": end_ts,
                "platforms": list(plat_set),
                "event_count": len(cl),
                "items": items,
            })

            report.correlation_links.append(
                CorrelationLink(
                    link_id=f"CORR-{link_seq:03d}",
                    link_type="temporal_cluster",
                    title=f"Coordinated Cross-Platform Activity Window ({start_ts[:16]})",
                    description=(
                        f"Detected {len(cl)} events occurring within a {self.window_minutes}-minute window "
                        f"across {', '.join(plat_set)}. Suggests active cross-channel coordination."
                    ),
                    confidence="MEDIUM",
                    platforms=list(plat_set),
                    evidence_ids=list(ev_set),
                    supporting_items=items,
                )
            )
            link_seq += 1

        return report


def correlate_evidence_sources(
    extraction_results: List[ExtractionResult],
    case_id: str = "CASE-UNKNOWN"
) -> CrossPlatformCorrelationReport:
    """Convenience facade for cross-platform correlation."""
    correlator = CrossPlatformCorrelator(window_minutes=30)
    return correlator.correlate(extraction_results, case_id=case_id)
