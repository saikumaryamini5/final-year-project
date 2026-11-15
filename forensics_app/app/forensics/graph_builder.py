"""
app/forensics/graph_builder.py - Interactive Forensic Relationship Graph Builder
================================================================================
Phase 5 — Advanced Forensic Intelligence & Relationship Visualization

Responsibilities:
  - Generates graph nodes and edges connecting employees, platforms, messages,
    attachments, external contacts, URLs, IP addresses, evidence, cases, and ledger blocks
  - Assigns distinct visual styling (colors, shapes, icons) per entity category
  - Attaches strict evidentiary provenance (source evidence ID, UTC timestamps, confidence)
  - Enforces evidentiary support: Rejects unsupported or unsubstantiated links
  - Supports filtering by case, entity type, date range, and risk level
  - Formats output for vis-network and Cytoscape.js rendering
"""
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from app.models.evidence import Evidence
from app.models.investigation import Investigation, InvestigationFinding
from app.models.custody import CustodyEvent
from app.blockchain.ledger import LedgerBlock
from app.forensics.artifact_extractor import ExtractedRecord, ExtractionResult
from app.forensics.correlation import CrossPlatformCorrelationReport, CorrelationLink

# Visual styling definitions per node type
NODE_STYLES = {
    "case":             {"shape": "diamond", "color": {"background": "#6366f1", "border": "#4338ca"}, "size": 32, "icon": "briefcase"},
    "employee":         {"shape": "dot",     "color": {"background": "#3b82f6", "border": "#1d4ed8"}, "size": 26, "icon": "person"},
    "external_contact": {"shape": "dot",     "color": {"background": "#f97316", "border": "#c2410c"}, "size": 24, "icon": "envelope-at"},
    "platform":         {"shape": "box",     "color": {"background": "#14b8a6", "border": "#0f766e"}, "size": 22, "icon": "chat-dots"},
    "message":          {"shape": "dot",     "color": {"background": "#64748b", "border": "#334155"}, "size": 14, "icon": "chat-left-text"},
    "file":             {"shape": "triangle","color": {"background": "#eab308", "border": "#a16207"}, "size": 22, "icon": "file-earmark"},
    "sensitive_file":   {"shape": "triangle","color": {"background": "#ef4444", "border": "#b91c1c"}, "size": 26, "icon": "file-earmark-lock"},
    "url":              {"shape": "hexagon", "color": {"background": "#ec4899", "border": "#be185d"}, "size": 20, "icon": "link-45deg"},
    "ip":               {"shape": "square",  "color": {"background": "#8b5cf6", "border": "#6d28d9"}, "size": 20, "icon": "hdd-network"},
    "evidence":         {"shape": "box",     "color": {"background": "#10b981", "border": "#047857"}, "size": 24, "icon": "folder"},
    "block":            {"shape": "box",     "color": {"background": "#059669", "border": "#065f46"}, "size": 20, "icon": "shield-check"},
}


class GraphNode:
    """Represents an individual entity in the forensic relationship graph."""
    def __init__(
        self,
        node_id: str,
        label: str,
        node_type: str,
        evidence_id: Optional[str] = None,
        case_id: Optional[str] = None,
        timestamp: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        risk_level: str = "LOW",
    ):
        self.node_id = node_id
        self.label = label
        self.node_type = node_type
        self.evidence_id = evidence_id
        self.case_id = case_id
        self.timestamp = timestamp
        self.details = details or {}
        self.risk_level = risk_level.upper()

        style = NODE_STYLES.get(node_type, NODE_STYLES["message"])
        self.shape = style["shape"]
        self.color = style["color"]
        self.size = style["size"]

    def to_dict(self) -> Dict[str, Any]:
        tooltip = (
            f"<b>{self.label}</b><br/>"
            f"Type: {self.node_type.replace('_', ' ').title()}<br/>"
            f"Evidence ID: {self.evidence_id or 'System/Case'}<br/>"
            f"Timestamp: {self.timestamp or 'N/A'}<br/>"
            f"Risk: {self.risk_level}"
        )
        return {
            "id": self.node_id,
            "label": self.label,
            "group": self.node_type,
            "shape": self.shape,
            "color": self.color,
            "size": self.size,
            "title": tooltip,
            "evidence_id": self.evidence_id,
            "case_id": self.case_id,
            "timestamp": self.timestamp,
            "risk_level": self.risk_level,
            "details": self.details,
        }


class GraphEdge:
    """Represents a verified relationship between two entities."""
    def __init__(
        self,
        source: str,
        target: str,
        label: str,
        evidence_id: Optional[str] = None,
        timestamp: Optional[str] = None,
        confidence: str = "HIGH",
        is_inferred: bool = False,
        details: Optional[Dict[str, Any]] = None,
    ):
        self.source = source
        self.target = target
        self.label = label
        self.evidence_id = evidence_id
        self.timestamp = timestamp
        self.confidence = confidence.upper()  # HIGH | MEDIUM | LOW
        self.is_inferred = is_inferred
        self.details = details or {}

    def to_dict(self) -> Dict[str, Any]:
        edge_style = {
            "from": self.source,
            "to": self.target,
            "label": self.label,
            "title": (
                f"Relationship: {self.label}<br/>"
                f"Evidence ID: {self.evidence_id or 'Derived/Case'}<br/>"
                f"Confidence: {self.confidence}<br/>"
                f"Inferred: {'Yes' if self.is_inferred else 'No (Direct Evidence)'}"
            ),
            "font": {"size": 9, "color": "#cbd5e1", "strokeWidth": 2, "strokeColor": "#0f172a"},
            "color": {"color": "#64748b", "highlight": "#38bdf8", "hover": "#38bdf8"},
            "dashes": self.is_inferred,
            "arrows": "to",
            "evidence_id": self.evidence_id,
            "timestamp": self.timestamp,
            "confidence": self.confidence,
            "is_inferred": self.is_inferred,
        }
        return edge_style


class ForensicGraphBuilder:
    """
    Constructs a comprehensive relationship graph across database evidence records,
    extracted messaging artifacts, cross-platform correlations, and blockchain blocks.
    """

    def __init__(self):
        self.nodes: Dict[str, GraphNode] = {}
        self.edges: List[GraphEdge] = []
        self._edge_keys: Set[Tuple[str, str, str]] = set()

    def add_node(self, node: GraphNode) -> None:
        if node.node_id not in self.nodes:
            self.nodes[node.node_id] = node
        else:
            # Upgrade risk level or metadata if new occurrence has higher severity
            existing = self.nodes[node.node_id]
            if node.risk_level in ["CRITICAL", "HIGH"] and existing.risk_level in ["LOW", "MEDIUM"]:
                existing.risk_level = node.risk_level
            if node.details:
                existing.details.update(node.details)

    def add_edge(self, edge: GraphEdge) -> bool:
        """
        Adds a relationship edge. Rejects self-loops and unsupported duplicates.
        """
        if edge.source == edge.target:
            return False  # Reject self-loops

        key = (edge.source, edge.target, edge.label)
        if key in self._edge_keys:
            return False

        # Verify that both endpoints exist in nodes registry
        if edge.source not in self.nodes or edge.target not in self.nodes:
            return False  # Reject unsupported dangling relationships

        self._edge_keys.add(key)
        self.edges.append(edge)
        return True

    def build_case_graph(
        self,
        case: Investigation,
        extraction_results: List[ExtractionResult],
        correlation_report: Optional[CrossPlatformCorrelationReport] = None,
        include_ledger: bool = True,
    ) -> Dict[str, Any]:
        """
        Builds the relationship network for an investigation case.
        """
        case_node_id = f"case_{case.case_id}"
        self.add_node(
            GraphNode(
                node_id=case_node_id,
                label=case.case_id,
                node_type="case",
                case_id=case.case_id,
                timestamp=case.created_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
                details={"title": case.title, "severity": case.severity, "status": case.status},
                risk_level=case.severity,
            )
        )

        # 1. Evidence items linked to the case
        for er in extraction_results:
            ev_node_id = f"evd_{er.evidence_id}"
            self.add_node(
                GraphNode(
                    node_id=ev_node_id,
                    label=er.evidence_id,
                    node_type="evidence",
                    evidence_id=er.evidence_id,
                    case_id=case.case_id,
                    details={"filename": er.source_filename, "size": er.source_file_size, "sha256": er.source_sha256},
                )
            )
            self.add_edge(
                GraphEdge(
                    source=ev_node_id,
                    target=case_node_id,
                    label="PART_OF_CASE",
                    evidence_id=er.evidence_id,
                    confidence="HIGH",
                )
            )

            # Platform nodes
            for plat in er.platforms:
                plat_node_id = f"plat_{plat.lower().replace(' ', '_')}"
                self.add_node(
                    GraphNode(
                        node_id=plat_node_id,
                        label=plat,
                        node_type="platform",
                        evidence_id=er.evidence_id,
                        case_id=case.case_id,
                    )
                )
                self.add_edge(
                    GraphEdge(
                        source=ev_node_id,
                        target=plat_node_id,
                        label="SOURCE_PLATFORM",
                        evidence_id=er.evidence_id,
                    )
                )

            # Records, senders, receivers, files, and URLs
            for r in er.records:
                sender_clean = r.sender.strip()
                recv_clean = r.receiver.strip()

                # Employee / Sender node
                is_ext_sender = any(ext_dom in sender_clean.lower() for ext_dom in ["@gmail.com", "@yahoo.com", "@proton.me", "@icloud.com", "@outlook.com"])
                sender_type = "external_contact" if is_ext_sender else "employee"
                sender_node_id = f"emp_{re.sub(r'[^a-zA-Z0-9_]', '_', sender_clean)}"

                self.add_node(
                    GraphNode(
                        node_id=sender_node_id,
                        label=sender_clean[:20],
                        node_type=sender_type,
                        evidence_id=er.evidence_id,
                        case_id=case.case_id,
                        timestamp=r.timestamp_utc,
                    )
                )

                # Receiver node (if distinct)
                if recv_clean and recv_clean.lower() not in ["unknown", "group/chat", "all"]:
                    is_ext_recv = any(ext_dom in recv_clean.lower() for ext_dom in ["@gmail.com", "@yahoo.com", "@proton.me", "@icloud.com", "@outlook.com"])
                    recv_type = "external_contact" if is_ext_recv else "employee"
                    recv_node_id = f"emp_{re.sub(r'[^a-zA-Z0-9_]', '_', recv_clean)}"

                    self.add_node(
                        GraphNode(
                            node_id=recv_node_id,
                            label=recv_clean[:20],
                            node_type=recv_type,
                            evidence_id=er.evidence_id,
                            case_id=case.case_id,
                            timestamp=r.timestamp_utc,
                        )
                    )

                    # Edge: sender -> receiver
                    self.add_edge(
                        GraphEdge(
                            source=sender_node_id,
                            target=recv_node_id,
                            label="COMMUNICATED_WITH",
                            evidence_id=er.evidence_id,
                            timestamp=r.timestamp_utc,
                            confidence="HIGH",
                            details={"excerpt": r.message_content[:80]},
                        )
                    )

                # Attachments
                for att in r.attachments:
                    fn = att.get("filename", "unnamed_attachment")
                    is_sens = att.get("is_sensitive", False)
                    file_node_id = f"file_{re.sub(r'[^a-zA-Z0-9_]', '_', fn)}"

                    self.add_node(
                        GraphNode(
                            node_id=file_node_id,
                            label=fn,
                            node_type="sensitive_file" if is_sens else "file",
                            evidence_id=er.evidence_id,
                            case_id=case.case_id,
                            timestamp=r.timestamp_utc,
                            risk_level="HIGH" if is_sens else "LOW",
                            details={"file_type": att.get("file_type"), "sha256": att.get("sha256")},
                        )
                    )

                    # Edge: sender -> attached file
                    self.add_edge(
                        GraphEdge(
                            source=sender_node_id,
                            target=file_node_id,
                            label="ATTACHED_FILE",
                            evidence_id=er.evidence_id,
                            timestamp=r.timestamp_utc,
                            confidence="HIGH",
                        )
                    )

                # URLs
                for u in r.urls:
                    clean_u = u.strip().rstrip("/?#")
                    if len(clean_u) > 10:
                        url_node_id = f"url_{re.sub(r'[^a-zA-Z0-9_]', '_', clean_u[:30])}"
                        is_exfil = any(cl in clean_u.lower() for cl in ["wetransfer.com", "mega.nz", "dropbox.com", "drive.google.com", "transfer.sh"])

                        self.add_node(
                            GraphNode(
                                node_id=url_node_id,
                                label=clean_u[:24] + "…",
                                node_type="url",
                                evidence_id=er.evidence_id,
                                case_id=case.case_id,
                                timestamp=r.timestamp_utc,
                                risk_level="CRITICAL" if is_exfil else "MEDIUM",
                                details={"full_url": clean_u, "is_cloud_exfiltration": is_exfil},
                            )
                        )

                        self.add_edge(
                            GraphEdge(
                                source=sender_node_id,
                                target=url_node_id,
                                label="SHARED_URL",
                                evidence_id=er.evidence_id,
                                timestamp=r.timestamp_utc,
                                confidence="HIGH",
                            )
                        )

        # 2. Blockchain Blocks & Custody Events (if enabled)
        if include_ledger:
            blocks = LedgerBlock.query.filter(LedgerBlock.block_index >= 0).order_by(LedgerBlock.block_index.desc()).limit(10).all()
            for b in blocks:
                block_node_id = f"block_{b.block_index}"
                self.add_node(
                    GraphNode(
                        node_id=block_node_id,
                        label=f"Block #{b.block_index}",
                        node_type="block",
                        evidence_id=b.evidence_id,
                        timestamp=b.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
                        details={"action": b.action, "block_hash": b.block_hash, "actor": b.performed_by},
                    )
                )

                ev_node_id = f"evd_{b.evidence_id}"
                if ev_node_id in self.nodes:
                    self.add_edge(
                        GraphEdge(
                            source=ev_node_id,
                            target=block_node_id,
                            label="SEALED_IN_LEDGER",
                            evidence_id=b.evidence_id,
                            timestamp=b.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
                            confidence="HIGH",
                        )
                    )

        # 3. Cross-platform correlation links
        if correlation_report:
            for cl in correlation_report.correlation_links:
                if len(cl.evidence_ids) >= 2:
                    ev1_node = f"evd_{cl.evidence_ids[0]}"
                    ev2_node = f"evd_{cl.evidence_ids[1]}"
                    if ev1_node in self.nodes and ev2_node in self.nodes:
                        self.add_edge(
                            GraphEdge(
                                source=ev1_node,
                                target=ev2_node,
                                label=f"CORRELATES_WITH ({cl.link_type})",
                                confidence=cl.confidence,
                                details={"title": cl.title, "description": cl.description},
                            )
                        )

        return self.to_dict()

    def to_dict(self) -> Dict[str, Any]:
        """Serializes graph data to JSON structure suitable for vis-network and Cytoscape.js."""
        return {
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self.edges],
            "total_nodes": len(self.nodes),
            "total_edges": len(self.edges),
            "legend": [
                {"type": k, "label": k.replace("_", " ").title(), "color": v["color"]["background"], "shape": v["shape"]}
                for k, v in NODE_STYLES.items()
            ],
        }


def build_forensic_relationship_graph(
    case: Investigation,
    extraction_results: List[ExtractionResult],
    correlation_report: Optional[CrossPlatformCorrelationReport] = None,
    include_ledger: bool = True,
) -> Dict[str, Any]:
    """Convenience facade to generate relationship graph data."""
    builder = ForensicGraphBuilder()
    return builder.build_case_graph(
        case=case,
        extraction_results=extraction_results,
        correlation_report=correlation_report,
        include_ledger=include_ledger,
    )
