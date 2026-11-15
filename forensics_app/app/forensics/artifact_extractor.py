"""
app/forensics/artifact_extractor.py - Social Media & Messaging Forensic Artifact Extractor
========================================================================================
Phase 4 — Advanced Digital Forensic Investigation

Responsibilities:
  - Format detection (WhatsApp, Telegram JSON/text, EML, CSV, Generic JSON, Generic TXT)
  - Safe parsing of messaging and communication archives
  - UTC timestamp normalization across varying regional date/time formats
  - Attachment metadata extraction and URL detection
  - Evidence integrity verification (source file SHA-256)
  - Provenance tracking (distinguishing extracted vs inferred attributes)
  - Robust error recovery for malformed or corrupted inputs
"""
import csv
import email
from email import policy
import email.utils
import io
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from app.utils.file_utils import compute_sha256

# Regular expressions for URL detection
URL_REGEX = re.compile(
    r"(?i)\b((?:https?://|www\d{0,3}[.]|[a-z0-9.\-]+[.][a-z]{2,4}/)(?:[^\s()<>]+|\(([^\s()<>]+|(\([^\s()<>]+\)))\))+(?:\(([^\s()<>]+|(\([^\s()<>]+\)))\)|[^\s`!()\[\]{};:'\".,<>?«»“”‘’]))",
    re.IGNORECASE
)

# Sensitive attachment extensions indicative of exfiltration or security risks
SENSITIVE_EXTENSIONS = {
    ".zip", ".rar", ".7z", ".tar", ".gz", ".sql", ".db", ".sqlite",
    ".pem", ".key", ".crt", ".env", ".bak", ".pst", ".kdbx", ".pcap"
}


class ExtractedRecord:
    """
    Standardized normalized representation of a single extracted communication event.
    """
    def __init__(
        self,
        record_id: str,
        evidence_id: str,
        platform: str,
        timestamp_utc: Optional[datetime],
        sender: str,
        receiver: str,
        message_content: str,
        direction: str = "unknown",
        attachments: Optional[List[Dict[str, Any]]] = None,
        urls: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        is_inferred: bool = False,
    ):
        self.record_id = record_id
        self.evidence_id = evidence_id
        self.platform = platform
        self.timestamp = timestamp_utc  # datetime object in UTC
        self.timestamp_utc = timestamp_utc.strftime("%Y-%m-%d %H:%M:%S UTC") if timestamp_utc else "UNKNOWN"
        self.timestamp_iso = timestamp_utc.isoformat() if timestamp_utc else None
        self.sender = sender or "UNKNOWN"
        self.receiver = receiver or "UNKNOWN"
        self.message_content = message_content or ""
        self.direction = direction  # inbound | outbound | internal | unknown
        self.attachments = attachments or []
        self.urls = urls or []
        self.metadata = metadata or {}
        self.is_inferred = is_inferred

    def to_dict(self) -> Dict[str, Any]:
        return {
            "record_id": self.record_id,
            "evidence_id": self.evidence_id,
            "platform": self.platform,
            "timestamp_utc": self.timestamp_utc,
            "timestamp_iso": self.timestamp_iso,
            "sender": self.sender,
            "receiver": self.receiver,
            "message_content": self.message_content,
            "direction": self.direction,
            "attachments": self.attachments,
            "urls": self.urls,
            "metadata": self.metadata,
            "is_inferred": self.is_inferred,
        }


class ExtractionResult:
    """
    Encapsulates the aggregate result of an artifact extraction operation.
    """
    def __init__(self, evidence_id: str, source_filename: str, source_sha256: str, source_file_size: int):
        self.evidence_id = evidence_id
        self.source_filename = source_filename
        self.source_sha256 = source_sha256
        self.source_file_size = source_file_size
        self.detected_format = "unknown"
        self.records: List[ExtractedRecord] = []
        self.errors: List[str] = []
        self.status = "SUCCESS"  # SUCCESS | PARTIAL | ERROR

    @property
    def total_records(self) -> int:
        return len(self.records)

    @property
    def total_attachments(self) -> int:
        return sum(len(r.attachments) for r in self.records)

    @property
    def total_urls(self) -> int:
        return sum(len(r.urls) for r in self.records)

    @property
    def unique_senders(self) -> List[str]:
        return sorted(list({r.sender for r in self.records if r.sender and r.sender != "UNKNOWN"}))

    @property
    def unique_receivers(self) -> List[str]:
        return sorted(list({r.receiver for r in self.records if r.receiver and r.receiver != "UNKNOWN"}))

    @property
    def platforms(self) -> List[str]:
        return sorted(list({r.platform for r in self.records}))

    @property
    def time_range(self) -> Dict[str, Optional[str]]:
        valid_ts = [r.timestamp for r in self.records if r.timestamp]
        if not valid_ts:
            return {"start": None, "end": None}
        return {
            "start": min(valid_ts).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "end": max(valid_ts).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "source_filename": self.source_filename,
            "source_sha256": self.source_sha256,
            "source_file_size": self.source_file_size,
            "detected_format": self.detected_format,
            "total_records": self.total_records,
            "total_attachments": self.total_attachments,
            "total_urls": self.total_urls,
            "unique_senders": self.unique_senders,
            "unique_receivers": self.unique_receivers,
            "platforms": self.platforms,
            "time_range": self.time_range,
            "status": self.status,
            "errors": self.errors,
            "records": [r.to_dict() for r in self.records],
        }


# ---------------------------------------------------------------------------
# Timestamp Normalization Helper
# ---------------------------------------------------------------------------

def normalize_timestamp_to_utc(raw_ts: Union[str, int, float, datetime]) -> Optional[datetime]:
    """
    Safely converts arbitrary timestamp formats into a timezone-naive UTC datetime object.
    Supports ISO strings, UNIX epoch seconds/millis, and standard messaging formats.
    """
    if raw_ts is None:
        return None

    if isinstance(raw_ts, datetime):
        if raw_ts.tzinfo is not None:
            return raw_ts.astimezone(timezone.utc).replace(tzinfo=None)
        return raw_ts

    if isinstance(raw_ts, (int, float)):
        # Check if timestamp is in milliseconds
        if raw_ts > 1e11:
            raw_ts = raw_ts / 1000.0
        try:
            return datetime.fromtimestamp(raw_ts, tz=timezone.utc).replace(tzinfo=None)
        except Exception:
            return None

    if not isinstance(raw_ts, str):
        return None

    cleaned = raw_ts.strip().strip("[]()")

    # ISO 8601 patterns
    iso_patterns = [
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
    ]
    for fmt in iso_patterns:
        try:
            dt = datetime.strptime(cleaned, fmt)
            if dt.tzinfo is not None:
                return dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt
        except ValueError:
            pass

    # WhatsApp & Chat Common Patterns
    chat_patterns = [
        "%d/%m/%Y, %H:%M:%S",
        "%d/%m/%y, %H:%M:%S",
        "%m/%d/%Y, %H:%M:%S",
        "%m/%d/%y, %H:%M:%S",
        "%d/%m/%Y, %H:%M",
        "%d/%m/%y, %H:%M",
        "%m/%d/%Y, %H:%M",
        "%m/%d/%y, %H:%M",
        "%d.%m.%Y, %H:%M:%S",
        "%d.%m.%Y %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
    ]
    # Handle AM/PM
    cleaned_ampm = cleaned.replace("\u202f", " ").replace("\xa0", " ")
    for fmt in chat_patterns:
        try:
            return datetime.strptime(cleaned_ampm, fmt)
        except ValueError:
            pass

        # Try with AM/PM
        try:
            return datetime.strptime(cleaned_ampm, f"{fmt} %p")
        except ValueError:
            pass

    # Fallback to email.utils.parsedate_to_datetime (RFC 2822 / 822)
    try:
        dt = email.utils.parsedate_to_datetime(cleaned)
        if dt is not None:
            if dt.tzinfo is not None:
                return dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt
    except Exception:
        pass

    return None


# ---------------------------------------------------------------------------
# Format Detection Engine
# ---------------------------------------------------------------------------

def detect_artifact_format(file_path: str, filename: Optional[str] = None) -> str:
    """
    Inspects file extension and first few kilobytes to identify artifact format.
    Returns: 'whatsapp_txt' | 'telegram_json' | 'eml' | 'csv' | 'generic_json' | 'generic_txt'
    """
    fname = (filename or os.path.basename(file_path)).lower()
    ext = os.path.splitext(fname)[1]

    if ext == ".eml" or ext == ".msg":
        return "eml"

    if ext == ".csv":
        return "csv"

    # Read sample content
    sample = ""
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            sample = f.read(4096)
    except Exception:
        return "unknown"

    # WhatsApp Text heuristics: lines starting with [date] or date - sender:
    whatsapp_regex = re.compile(
        r"^(\[?\d{1,4}[/\-\.]\d{1,2}[/\-\.]\d{1,4}[,\s]+\d{1,2}:\d{1,2}(?::\d{1,2})?(?:\s*[AaPp][Mm])?\]?)[ -]+([^:]+):",
        re.MULTILINE
    )
    if whatsapp_regex.search(sample):
        return "whatsapp_txt"

    # JSON formats
    if ext == ".json":
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                data = json.load(f)
            if isinstance(data, dict):
                if "messages" in data and ("name" in data or "type" in data):
                    return "telegram_json"
            return "generic_json"
        except Exception:
            return "generic_json"

    if sample.strip().startswith("{") or (sample.strip().startswith("[") and not sample.strip().startswith("[" + str(sample.strip()[1:3]))):
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                data = json.load(f)
            if isinstance(data, dict):
                if "messages" in data and ("name" in data or "type" in data):
                    return "telegram_json"
            return "generic_json"
        except Exception:
            pass

    # Check for email headers in text
    if re.search(r"^(From:|To:|Subject:|Received:|Date:)", sample, re.MULTILINE | re.IGNORECASE):
        return "eml"

    if ext in [".txt", ".log"]:
        return "generic_txt"

    return "generic_txt"


# ---------------------------------------------------------------------------
# Specialized Parsers
# ---------------------------------------------------------------------------

def parse_whatsapp_chat(
    file_path: str,
    evidence_id: str,
    result: ExtractionResult
) -> None:
    """
    Parses WhatsApp exported .txt chat logs.
    Handles multiline messages, attachments, media omission indicators, and URLs.
    """
    line_pattern = re.compile(
        r"^\[?(\d{1,4}[/\-\.]\d{1,2}[/\-\.]\d{1,4}[,\s]+\d{1,2}:\d{1,2}(?::\d{1,2})?(?:\s*[AaPp][Mm])?)\]?[ -]+([^:]+):\s*(.*)$"
    )
    system_pattern = re.compile(
        r"^\[?(\d{1,4}[/\-\.]\d{1,2}[/\-\.]\d{1,4}[,\s]+\d{1,2}:\d{1,2}(?::\d{1,2})?(?:\s*[AaPp][Mm])?)\]?[ -]+([^:]+)$"
    )

    current_record: Optional[ExtractedRecord] = None
    seq = 1

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line_num, line in enumerate(f, 1):
            line_str = line.rstrip("\r\n")
            if not line_str.strip():
                continue

            match = line_pattern.match(line_str)
            if match:
                # Flush previous record
                if current_record:
                    result.records.append(current_record)

                raw_ts, sender, content = match.groups()
                sender = sender.strip()
                dt = normalize_timestamp_to_utc(raw_ts)

                # Check for attachments
                attachments = []
                # Matches: <attached: filename> or filename (file attached)
                att_match = re.search(r"<attached:\s*([^>]+)>|([^\(\)]+)\s*\((?:file attached|image omitted|video omitted)\)", content, re.IGNORECASE)
                if att_match:
                    fname = (att_match.group(1) or att_match.group(2) or "attachment").strip()
                    ext = os.path.splitext(fname)[1].lower()
                    attachments.append({
                        "filename": fname,
                        "file_type": ext.lstrip(".") or "unknown",
                        "file_size": None,
                        "sha256": None,
                        "is_sensitive": ext in SENSITIVE_EXTENSIONS,
                    })

                # Check for URLs
                found_urls = [m[0] for m in URL_REGEX.findall(content)]

                current_record = ExtractedRecord(
                    record_id=f"{evidence_id}-WA-{seq:04d}",
                    evidence_id=evidence_id,
                    platform="WhatsApp",
                    timestamp_utc=dt,
                    sender=sender,
                    receiver="Group/Chat",
                    message_content=content,
                    direction="unknown",
                    attachments=attachments,
                    urls=found_urls,
                    metadata={"source_line": line_num, "raw_timestamp": raw_ts},
                    is_inferred=False,
                )
                seq += 1
            else:
                # System message check
                sys_match = system_pattern.match(line_str)
                if sys_match and not current_record:
                    raw_ts, sys_text = sys_match.groups()
                    dt = normalize_timestamp_to_utc(raw_ts)
                    result.records.append(
                        ExtractedRecord(
                            record_id=f"{evidence_id}-WA-SYS-{seq:04d}",
                            evidence_id=evidence_id,
                            platform="WhatsApp",
                            timestamp_utc=dt,
                            sender="SYSTEM",
                            receiver="ALL",
                            message_content=sys_text.strip(),
                            direction="internal",
                            metadata={"source_line": line_num, "is_system_event": True},
                            is_inferred=False,
                        )
                    )
                    seq += 1
                elif current_record:
                    # Append continuation line to current message
                    current_record.message_content += "\n" + line_str
                    # Check for additional URLs on continuation lines
                    for u in URL_REGEX.findall(line_str):
                        if u[0] not in current_record.urls:
                            current_record.urls.append(u[0])

    if current_record:
        result.records.append(current_record)


def parse_telegram_json(
    file_path: str,
    evidence_id: str,
    result: ExtractionResult
) -> None:
    """
    Parses Telegram JSON exported chat files (Desktop export result.json).
    """
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)
    except Exception as exc:
        result.errors.append(f"Telegram JSON parse failure: {str(exc)}")
        result.status = "PARTIAL"
        return

    chat_name = data.get("name", "Telegram Chat")
    messages = data.get("messages", [])

    if not isinstance(messages, list):
        result.errors.append("Invalid Telegram JSON: 'messages' key is not a list")
        result.status = "ERROR"
        return

    for idx, msg in enumerate(messages, 1):
        if not isinstance(msg, dict):
            continue

        msg_type = msg.get("type", "message")
        if msg_type != "message":
            continue

        raw_date = msg.get("date")
        dt = normalize_timestamp_to_utc(raw_date)

        sender = msg.get("from") or msg.get("from_id") or "UNKNOWN"

        # Telegram text can be a string or a list of text entities/objects
        text_obj = msg.get("text", "")
        message_content = ""
        urls = []

        if isinstance(text_obj, str):
            message_content = text_obj
        elif isinstance(text_obj, list):
            parts = []
            for item in text_obj:
                if isinstance(item, str):
                    parts.append(item)
                elif isinstance(item, dict):
                    parts.append(item.get("text", ""))
                    if item.get("type") in ["link", "url"]:
                        urls.append(item.get("text", ""))
            message_content = "".join(parts)

        # Detect regex URLs as well
        for u in URL_REGEX.findall(message_content):
            if u[0] not in urls:
                urls.append(u[0])

        # Attachments
        attachments = []
        file_name = msg.get("file_name") or msg.get("file")
        if file_name:
            fname = os.path.basename(str(file_name))
            ext = os.path.splitext(fname)[1].lower()
            attachments.append({
                "filename": fname,
                "file_type": ext.lstrip(".") or msg.get("media_type") or "file",
                "file_size": msg.get("file_size"),
                "sha256": None,
                "is_sensitive": ext in SENSITIVE_EXTENSIONS,
            })
        elif msg.get("photo"):
            attachments.append({
                "filename": f"photo_{msg.get('id', idx)}.jpg",
                "file_type": "jpg",
                "file_size": None,
                "sha256": None,
                "is_sensitive": False,
            })

        rec = ExtractedRecord(
            record_id=f"{evidence_id}-TG-{msg.get('id', idx):04d}",
            evidence_id=evidence_id,
            platform="Telegram",
            timestamp_utc=dt,
            sender=str(sender),
            receiver=chat_name,
            message_content=message_content,
            direction="unknown",
            attachments=attachments,
            urls=urls,
            metadata={
                "telegram_msg_id": msg.get("id"),
                "chat_name": chat_name,
                "media_type": msg.get("media_type"),
            },
            is_inferred=False,
        )
        result.records.append(rec)


def parse_eml_email(
    file_path: str,
    evidence_id: str,
    result: ExtractionResult
) -> None:
    """
    Parses RFC 822 / MIME .eml email message files.
    """
    try:
        with open(file_path, "rb") as f:
            msg = email.message_from_binary_file(f, policy=policy.default)
    except Exception as exc:
        result.errors.append(f"EML read failure: {str(exc)}")
        result.status = "ERROR"
        return

    sender = msg.get("From", "UNKNOWN")
    to_field = msg.get("To", "UNKNOWN")
    cc_field = msg.get("Cc", "")
    bcc_field = msg.get("Bcc", "")
    subject = msg.get("Subject", "(No Subject)")
    raw_date = msg.get("Date")

    dt = normalize_timestamp_to_utc(raw_date)

    receivers = [to_field]
    if cc_field:
        receivers.append(f"CC: {cc_field}")
    if bcc_field:
        receivers.append(f"BCC: {bcc_field}")
    receiver_str = "; ".join(filter(None, receivers))

    # Extract body and attachments
    body_parts = []
    attachments = []

    for part in msg.walk():
        content_disposition = str(part.get("Content-Disposition", ""))
        content_type = part.get_content_type()

        if "attachment" in content_disposition.lower() or part.get_filename():
            fname = part.get_filename() or "unnamed_attachment"
            ext = os.path.splitext(fname)[1].lower()
            payload = part.get_payload(decode=True) or b""
            att_hash = None
            if payload:
                import hashlib
                att_hash = hashlib.sha256(payload).hexdigest()

            attachments.append({
                "filename": fname,
                "file_type": ext.lstrip(".") or content_type,
                "file_size": len(payload),
                "sha256": att_hash,
                "is_sensitive": ext in SENSITIVE_EXTENSIONS,
            })
        elif content_type in ["text/plain", "text/html"]:
            try:
                payload = part.get_payload(decode=True)
                charset = part.get_content_charset() or "utf-8"
                if payload:
                    body_parts.append(payload.decode(charset, errors="ignore"))
            except Exception:
                pass

    full_body = "\n".join(body_parts)
    message_content = f"Subject: {subject}\n\n{full_body}".strip()

    # URLs
    urls = [u[0] for u in URL_REGEX.findall(message_content)]

    # Infer message direction based on sender/receiver domains
    direction = "unknown"
    if "@" in sender and "@" in to_field:
        sender_domain = sender.split("@")[-1].strip(">").lower()
        to_domain = to_field.split("@")[-1].strip(">").lower()
        if sender_domain == to_domain:
            direction = "internal"
        elif any(webmail in to_domain for webmail in ["gmail.com", "yahoo.com", "proton.me", "outlook.com", "icloud.com"]):
            direction = "outbound"
        else:
            direction = "outbound"

    rec = ExtractedRecord(
        record_id=f"{evidence_id}-EML-0001",
        evidence_id=evidence_id,
        platform="Email",
        timestamp_utc=dt,
        sender=sender,
        receiver=receiver_str,
        message_content=message_content,
        direction=direction,
        attachments=attachments,
        urls=urls,
        metadata={
            "subject": subject,
            "message_id": msg.get("Message-ID", "N/A"),
            "raw_date": raw_date,
        },
        is_inferred=(direction != "unknown"),
    )
    result.records.append(rec)


def parse_communication_csv(
    file_path: str,
    evidence_id: str,
    result: ExtractionResult
) -> None:
    """
    Parses generic communication records from CSV format.
    """
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f)
            fieldnames = [fn.lower().strip() for fn in (reader.fieldnames or [])]

            # Header mapping
            ts_key = next((f for f in fieldnames if "time" in f or "date" in f), None)
            sender_key = next((f for f in fieldnames if "from" in f or "sender" in f or "author" in f or "user" in f), None)
            recv_key = next((f for f in fieldnames if "to" in f or "recv" in f or "recipient" in f or "target" in f), None)
            content_key = next((f for f in fieldnames if "msg" in f or "content" in f or "text" in f or "body" in f), None)
            platform_key = next((f for f in fieldnames if "plat" in f or "source" in f or "app" in f), None)
            att_key = next((f for f in fieldnames if "att" in f or "file" in f), None)

            seq = 1
            for row in reader:
                # normalize keys to lowercase
                lower_row = {k.lower().strip(): v for k, v in row.items() if k}

                raw_ts = lower_row.get(ts_key) if ts_key else None
                sender = lower_row.get(sender_key) if sender_key else "UNKNOWN"
                receiver = lower_row.get(recv_key) if recv_key else "UNKNOWN"
                content = lower_row.get(content_key) if content_key else ""
                platform = lower_row.get(platform_key) if platform_key else "CSV Communication"
                att_val = lower_row.get(att_key) if att_key else None

                dt = normalize_timestamp_to_utc(raw_ts)

                attachments = []
                if att_val:
                    for f in att_val.split(";"):
                        f = f.strip()
                        if f:
                            ext = os.path.splitext(f)[1].lower()
                            attachments.append({
                                "filename": f,
                                "file_type": ext.lstrip(".") or "unknown",
                                "file_size": None,
                                "sha256": None,
                                "is_sensitive": ext in SENSITIVE_EXTENSIONS,
                            })

                urls = [u[0] for u in URL_REGEX.findall(content)]

                result.records.append(
                    ExtractedRecord(
                        record_id=f"{evidence_id}-CSV-{seq:04d}",
                        evidence_id=evidence_id,
                        platform=platform,
                        timestamp_utc=dt,
                        sender=sender,
                        receiver=receiver,
                        message_content=content,
                        direction="unknown",
                        attachments=attachments,
                        urls=urls,
                        metadata={"csv_row_index": seq},
                        is_inferred=False,
                    )
                )
                seq += 1
    except Exception as exc:
        result.errors.append(f"CSV parse failure: {str(exc)}")
        result.status = "PARTIAL"


def parse_generic_json(
    file_path: str,
    evidence_id: str,
    result: ExtractionResult
) -> None:
    """
    Parses generic JSON messaging lists (Slack, Discord, or generic arrays).
    """
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)
    except Exception as exc:
        result.errors.append(f"Generic JSON read failure: {str(exc)}")
        result.status = "ERROR"
        return

    items = data if isinstance(data, list) else data.get("messages", data.get("data", [data]))
    if not isinstance(items, list):
        items = [items]

    for idx, item in enumerate(items, 1):
        if not isinstance(item, dict):
            continue

        raw_ts = item.get("timestamp") or item.get("ts") or item.get("date") or item.get("created_at")
        dt = normalize_timestamp_to_utc(raw_ts)

        sender = item.get("sender") or item.get("user") or item.get("from") or item.get("author") or "UNKNOWN"
        receiver = item.get("receiver") or item.get("to") or item.get("channel") or "UNKNOWN"
        content = item.get("content") or item.get("message") or item.get("text") or item.get("body") or ""

        attachments = []
        att_raw = item.get("attachments") or item.get("files")
        if isinstance(att_raw, list):
            for a in att_raw:
                if isinstance(a, str):
                    ext = os.path.splitext(a)[1].lower()
                    attachments.append({
                        "filename": a,
                        "file_type": ext.lstrip("."),
                        "file_size": None,
                        "sha256": None,
                        "is_sensitive": ext in SENSITIVE_EXTENSIONS,
                    })
                elif isinstance(a, dict):
                    fn = a.get("filename") or a.get("name") or "unnamed"
                    ext = os.path.splitext(fn)[1].lower()
                    attachments.append({
                        "filename": fn,
                        "file_type": a.get("file_type") or ext.lstrip("."),
                        "file_size": a.get("size") or a.get("file_size"),
                        "sha256": a.get("sha256"),
                        "is_sensitive": ext in SENSITIVE_EXTENSIONS,
                    })

        urls = [u[0] for u in URL_REGEX.findall(content)]

        result.records.append(
            ExtractedRecord(
                record_id=f"{evidence_id}-JSON-{idx:04d}",
                evidence_id=evidence_id,
                platform=item.get("platform", "JSON Conversation"),
                timestamp_utc=dt,
                sender=str(sender),
                receiver=str(receiver),
                message_content=str(content),
                direction="unknown",
                attachments=attachments,
                urls=urls,
                metadata={"raw_keys": list(item.keys())},
                is_inferred=False,
            )
        )


def parse_generic_text(
    file_path: str,
    evidence_id: str,
    result: ExtractionResult
) -> None:
    """
    Fallback parser for generic line-based conversation or logs.
    """
    seq = 1
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line_num, line in enumerate(f, 1):
            line_str = line.strip()
            if not line_str:
                continue

            # Check if line has a timestamp or sender prefix
            dt = None
            sender = "UNKNOWN"
            content = line_str

            # Simple regex: [YYYY-MM-DD HH:MM:SS] Sender: Message
            m = re.match(r"^\[?(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})\]?\s*(?:<([^>]+)>|([^:]+):)?\s*(.*)$", line_str)
            if m:
                raw_ts, s1, s2, rest = m.groups()
                dt = normalize_timestamp_to_utc(raw_ts)
                sender = (s1 or s2 or "UNKNOWN").strip()
                content = rest

            urls = [u[0] for u in URL_REGEX.findall(content)]

            result.records.append(
                ExtractedRecord(
                    record_id=f"{evidence_id}-TXT-{seq:04d}",
                    evidence_id=evidence_id,
                    platform="Text Log",
                    timestamp_utc=dt,
                    sender=sender,
                    receiver="UNKNOWN",
                    message_content=content,
                    direction="unknown",
                    attachments=[],
                    urls=urls,
                    metadata={"line_number": line_num},
                    is_inferred=False,
                )
            )
            seq += 1


# ---------------------------------------------------------------------------
# Public Facade
# ---------------------------------------------------------------------------

def extract_artifacts(
    file_path: str,
    evidence_id: Optional[str] = None,
    filename: Optional[str] = None
) -> ExtractionResult:
    """
    Master artifact extraction engine.
    - Calculates source file SHA-256 hash.
    - Automatically identifies format.
    - Extracts messages, attachment metadata, normalized UTC timestamps, and URLs.
    - Captures errors gracefully without altering the source file.
    """
    if not os.path.exists(file_path):
        res = ExtractionResult(evidence_id or "EVD-UNKNOWN", filename or "UNKNOWN", "", 0)
        res.errors.append(f"File not found on disk at: {file_path}")
        res.status = "ERROR"
        return res

    # Compute source file hash and size (read-only)
    source_sha256 = compute_sha256(file_path)
    source_size = os.path.getsize(file_path)
    actual_filename = filename or os.path.basename(file_path)
    ev_id = evidence_id or f"EVD-{source_sha256[:8].upper()}"

    result = ExtractionResult(
        evidence_id=ev_id,
        source_filename=actual_filename,
        source_sha256=source_sha256,
        source_file_size=source_size,
    )

    fmt = detect_artifact_format(file_path, actual_filename)
    result.detected_format = fmt

    try:
        if fmt == "whatsapp_txt":
            parse_whatsapp_chat(file_path, ev_id, result)
        elif fmt == "telegram_json":
            parse_telegram_json(file_path, ev_id, result)
        elif fmt == "eml":
            parse_eml_email(file_path, ev_id, result)
        elif fmt == "csv":
            parse_communication_csv(file_path, ev_id, result)
        elif fmt == "generic_json":
            parse_generic_json(file_path, ev_id, result)
        else:
            parse_generic_text(file_path, ev_id, result)
    except Exception as exc:
        result.errors.append(f"Extraction error during {fmt} parsing: {str(exc)}")
        result.status = "PARTIAL" if result.records else "ERROR"

    if result.errors and not result.records:
        result.status = "ERROR"
    elif result.errors and result.records:
        result.status = "PARTIAL"
    else:
        result.status = "SUCCESS"

    return result
