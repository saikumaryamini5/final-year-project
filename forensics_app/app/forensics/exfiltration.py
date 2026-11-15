"""
app/forensics/exfiltration.py - Data Exfiltration Pathway Reconstruction Engine
================================================================================
Phase 5 — Advanced Forensic Intelligence & Pathway Reconstruction

Responsibilities:
  - Sequences multi-stage data exfiltration pathways from initial staging to transmission
  - Reconstructs chronological chain: Employee -> Message -> File -> External Destination -> Ledger Block
  - Strictly distinguishes:
      • Confirmed Observations (direct textual / hash proof in evidence)
      • Possible Relationships (corroborated timing or common identity)
      • Unverified Hypotheses (suggested correlation requiring confirmation)
      • Missing Evidence (necessary logs/artifacts not present in corpus)
  - Prohibits premature claims of completed transfer unless network flow / delivery receipts confirm it
"""
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

from app.forensics.artifact_extractor import ExtractedRecord, ExtractionResult

CLOUD_DESTINATIONS = {
    "wetransfer.com": "WeTransfer Cloud File Drop",
    "mega.nz": "Mega Encrypted Cloud Storage",
    "dropbox.com": "Dropbox External Storage",
    "drive.google.com": "Google Drive (External/Personal)",
    "transfer.sh": "Transfer.sh Ephemeral Storage",
    "anonfiles.com": "AnonFiles Anonymous Drop",
}


class PathwayStage:
    """Represents a single step in a reconstructed data exfiltration chain."""
    def __init__(
        self,
        step_number: int,
        title: str,
        stage_category: str,  # staging | transmission | destination | concealment
        description: str,
        evidence_status: str,  # CONFIRMED_OBSERVATION | POSSIBLE_RELATIONSHIP | UNVERIFIED_HYPOTHESIS | MISSING_EVIDENCE
        actor: str,
        timestamp_utc: Optional[str],
        evidence_id: str,
        target_destination: str = "",
        supporting_quotes: Optional[List[str]] = None,
    ):
        self.step_number = step_number
        self.title = title
        self.stage_category = stage_category
        self.description = description
        self.evidence_status = evidence_status
        self.actor = actor
        self.timestamp_utc = timestamp_utc or "UNKNOWN"
        self.evidence_id = evidence_id
        self.target_destination = target_destination
        self.supporting_quotes = supporting_quotes or []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step_number": self.step_number,
            "title": self.title,
            "stage_category": self.stage_category,
            "description": self.description,
            "evidence_status": self.evidence_status,
            "actor": self.actor,
            "timestamp_utc": self.timestamp_utc,
            "evidence_id": self.evidence_id,
            "target_destination": self.target_destination,
            "supporting_quotes": self.supporting_quotes,
        }


class ExfiltrationPathway:
    """Encapsulates a full potential exfiltration pathway reconstructed across evidence."""
    def __init__(
        self,
        pathway_id: str,
        case_id: str,
        employee: str,
        target_file_or_data: str,
        destination: str,
        confidence: str,
    ):
        self.pathway_id = pathway_id
        self.case_id = case_id
        self.employee = employee
        self.target_file_or_data = target_file_or_data
        self.destination = destination
        self.confidence = confidence  # HIGH | MEDIUM | LOW
        self.stages: List[PathwayStage] = []
        self.missing_evidence: List[str] = []
        self.disclaimer: str = (
            "FORENSIC CAUTION: Identification of an exfiltration pathway establishes that communication "
            "and file staging occurred. It DOES NOT prove successful off-premise receipt unless outbound "
            "network flow / HTTP 200 upload receipts are independently confirmed."
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pathway_id": self.pathway_id,
            "case_id": self.case_id,
            "employee": self.employee,
            "target_file_or_data": self.target_file_or_data,
            "destination": self.destination,
            "confidence": self.confidence,
            "stages": [s.to_dict() for s in self.stages],
            "missing_evidence": self.missing_evidence,
            "disclaimer": self.disclaimer,
        }


class ExfiltrationPathwayReconstructor:
    """
    Analyzes multi-source extraction results to reconstruct chronological data exfiltration sequences.
    """

    def __init__(self):
        pass

    def reconstruct(
        self,
        extraction_results: List[ExtractionResult],
        case_id: str = "CASE-UNKNOWN"
    ) -> List[ExfiltrationPathway]:
        pathways: List[ExfiltrationPathway] = []
        pathway_seq = 1

        all_records: List[ExtractedRecord] = [r for er in extraction_results for r in er.records]

        # Scan for sensitive file transfers or external cloud links
        for er in extraction_results:
            for r in er.records:
                sensitive_atts = [a for a in r.attachments if a.get("is_sensitive")]
                exfil_urls = []
                for u in r.urls:
                    for dom, desc in CLOUD_DESTINATIONS.items():
                        if dom in u.lower():
                            exfil_urls.append((u, desc))

                is_external_recipient = any(
                    ext in r.receiver.lower() for ext in ["@gmail.com", "@yahoo.com", "@proton.me", "@icloud.com"]
                ) or (r.direction == "outbound")

                # If this message has a sensitive attachment OR an exfiltration URL OR external recipient
                if sensitive_atts or exfil_urls or (is_external_recipient and len(r.message_content) > 20):
                    pw_id = f"PATH-{pathway_seq:03d}"
                    target_file = sensitive_atts[0]["filename"] if sensitive_atts else ("Cloud Staging URL" if exfil_urls else "Message Content")
                    dest_desc = exfil_urls[0][1] if exfil_urls else (r.receiver if is_external_recipient else "External Recipient")

                    pathway = ExfiltrationPathway(
                        pathway_id=pw_id,
                        case_id=case_id,
                        employee=r.sender,
                        target_file_or_data=target_file,
                        destination=dest_desc,
                        confidence="HIGH" if (sensitive_atts and exfil_urls) else "MEDIUM",
                    )

                    step = 1

                    # Stage 1: Data Preparation / Reference
                    pathway.stages.append(
                        PathwayStage(
                            step_number=step,
                            title="Data Consolidation & Preparation",
                            stage_category="staging",
                            description=f"Employee '{r.sender}' referenced or prepared corporate asset '{target_file}'.",
                            evidence_status="CONFIRMED_OBSERVATION",
                            actor=r.sender,
                            timestamp_utc=r.timestamp_utc,
                            evidence_id=er.evidence_id,
                            supporting_quotes=[r.message_content[:120]],
                        )
                    )
                    step += 1

                    # Stage 2: Transmission / Attachment Dispatch
                    if sensitive_atts:
                        pathway.stages.append(
                            PathwayStage(
                                step_number=step,
                                title=f"Attachment Dispatch ({target_file})",
                                stage_category="transmission",
                                description=f"Asset attached to outgoing {r.platform} message by {r.sender}.",
                                evidence_status="CONFIRMED_OBSERVATION",
                                actor=r.sender,
                                timestamp_utc=r.timestamp_utc,
                                evidence_id=er.evidence_id,
                                target_destination=r.receiver,
                                supporting_quotes=[f"Attachment: {target_file} ({sensitive_atts[0].get('file_type')})"],
                            )
                        )
                        step += 1

                    # Stage 3: External Cloud Hosting / Routing
                    if exfil_urls:
                        pathway.stages.append(
                            PathwayStage(
                                step_number=step,
                                title=f"External Cloud Staging Link ({exfil_urls[0][1]})",
                                stage_category="destination",
                                description=f"Outbound transfer URL created/shared: {exfil_urls[0][0]}",
                                evidence_status="CONFIRMED_OBSERVATION",
                                actor=r.sender,
                                timestamp_utc=r.timestamp_utc,
                                evidence_id=er.evidence_id,
                                target_destination=exfil_urls[0][0],
                                supporting_quotes=[exfil_urls[0][0]],
                            )
                        )
                        step += 1
                    elif is_external_recipient:
                        pathway.stages.append(
                            PathwayStage(
                                step_number=step,
                                title=f"Personal Webmail Dispatch ({r.receiver})",
                                stage_category="destination",
                                description=f"Communication directed to non-corporate webmail destination: {r.receiver}",
                                evidence_status="CONFIRMED_OBSERVATION",
                                actor=r.sender,
                                timestamp_utc=r.timestamp_utc,
                                evidence_id=er.evidence_id,
                                target_destination=r.receiver,
                                supporting_quotes=[f"To: {r.receiver}"],
                            )
                        )
                        step += 1

                    # Stage 4: Network Egress & Delivery Verification (Hypothesis / Missing Evidence)
                    pathway.stages.append(
                        PathwayStage(
                            step_number=step,
                            title="Network Egress / Remote Ingestion",
                            stage_category="egress",
                            description="Verification of full payload transfer over corporate gateway.",
                            evidence_status="UNVERIFIED_HYPOTHESIS",
                            actor="Network Gateway / External Client",
                            timestamp_utc="PENDING_TELEMETRY",
                            evidence_id=er.evidence_id,
                            target_destination=dest_desc,
                            supporting_quotes=["Requires perimeter proxy logs to confirm HTTP 200 upload status"],
                        )
                    )

                    # Evidence Gaps
                    pathway.missing_evidence = [
                        "Firewall / Proxy egress logs for target IP block to verify successful data transfer.",
                        "Endpoint local USBSTOR or $MFT log verifying previous extraction from local disk.",
                        "Target server HTTP access log confirming recipient download.",
                    ]

                    pathways.append(pathway)
                    pathway_seq += 1

                    if len(pathways) >= 10:
                        break
            if len(pathways) >= 10:
                break

        return pathways


def reconstruct_exfiltration_pathways(
    extraction_results: List[ExtractionResult],
    case_id: str = "CASE-UNKNOWN"
) -> List[ExfiltrationPathway]:
    """Convenience facade for exfiltration pathway reconstruction."""
    reconstructor = ExfiltrationPathwayReconstructor()
    return reconstructor.reconstruct(extraction_results, case_id=case_id)
