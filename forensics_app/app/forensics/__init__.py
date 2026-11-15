"""
app/forensics/__init__.py - Forensic Extraction, Intelligence, and Visualization Modules
========================================================================================
Phase 4 & Phase 5 — Advanced Forensic Intelligence & Relationship Visualization
"""
from app.forensics.artifact_extractor import (
    extract_artifacts,
    detect_artifact_format,
    normalize_timestamp_to_utc,
    ExtractedRecord,
    ExtractionResult,
)
from app.forensics.insider_threat import (
    InsiderThreatAnalyzer,
    analyze_evidence_for_threats,
    SuspiciousIndicator,
    InsiderThreatAnalysisResult,
)
from app.forensics.correlation import (
    CrossPlatformCorrelator,
    correlate_evidence_sources,
    CrossPlatformCorrelationReport,
    CorrelationLink,
)
from app.forensics.ai_assistant import (
    synthesize_investigation_findings,
)
from app.forensics.report_generator import (
    generate_case_investigation_pdf_report,
)
from app.forensics.graph_builder import (
    ForensicGraphBuilder,
    build_forensic_relationship_graph,
    GraphNode,
    GraphEdge,
)
from app.forensics.exfiltration import (
    ExfiltrationPathwayReconstructor,
    reconstruct_exfiltration_pathways,
    ExfiltrationPathway,
    PathwayStage,
)
from app.forensics.behavioral_analytics import (
    BehavioralAnalyticsEngine,
    analyze_behavioral_patterns,
    BehavioralProfile,
)
from app.forensics.multi_case_correlation import (
    MultiCaseCorrelator,
    correlate_multiple_cases,
    MultiCaseCorrelationReport,
    SharedCaseIndicator,
)

__all__ = [
    "extract_artifacts",
    "detect_artifact_format",
    "normalize_timestamp_to_utc",
    "ExtractedRecord",
    "ExtractionResult",
    "InsiderThreatAnalyzer",
    "analyze_evidence_for_threats",
    "SuspiciousIndicator",
    "InsiderThreatAnalysisResult",
    "CrossPlatformCorrelator",
    "correlate_evidence_sources",
    "CrossPlatformCorrelationReport",
    "CorrelationLink",
    "synthesize_investigation_findings",
    "generate_case_investigation_pdf_report",
    "ForensicGraphBuilder",
    "build_forensic_relationship_graph",
    "GraphNode",
    "GraphEdge",
    "ExfiltrationPathwayReconstructor",
    "reconstruct_exfiltration_pathways",
    "ExfiltrationPathway",
    "PathwayStage",
    "BehavioralAnalyticsEngine",
    "analyze_behavioral_patterns",
    "BehavioralProfile",
    "MultiCaseCorrelator",
    "correlate_multiple_cases",
    "MultiCaseCorrelationReport",
    "SharedCaseIndicator",
]
