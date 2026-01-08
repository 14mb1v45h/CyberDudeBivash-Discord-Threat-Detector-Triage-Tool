#!/usr/bin/env python3
"""
CyberDudeBivash Discord Threat Detector & Triage Tool v2026.1
Secure zero-trust scanner for Discord exports: Detects stealers, extracts IOCs, scores risks, generates playbooks.
Zero-Trust Design: Validate all, assume breach, least privilege.
Future-Proof: Modular for AI/webhooks.
"""

import argparse
import json
import logging
import re
import zipfile
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, ValidationError, field_validator

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

class Message(BaseModel):
    ID: str
    Timestamp: str
    Contents: str
    Attachments: List[Dict[str, Any]] = []

    @field_validator('Timestamp')
    @classmethod
    def validate_timestamp(cls, v: str) -> str:
        try:
            datetime.fromisoformat(v.replace('Z', '+00:00'))
        except ValueError:
            raise ValueError("Invalid timestamp format")
        return v

class ChannelMetadata(BaseModel):
    channel_id: str
    name: Optional[str] = None
    users: Optional[List[str]] = None

class IOC(BaseModel):
    type: str  # url, file, wallet, etc.
    value: str
    risk: int  # 0-100

class Detection(BaseModel):
    message_id: str
    pattern: str  # e.g., "fake_nitro", "token_grab"
    description: str
    iocs: List[IOC]

class TriageReport(BaseModel):
    total_messages: int
    detections: List[Detection]
    risk_score: int  # 0-100 aggregate
    playbooks: List[str]
    summary: str

def safe_extract_zip(zip_path: Path, extract_dir: Path) -> None:
    """Zero-trust ZIP extraction: Validate paths, no symlinks/exec."""
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.namelist():
            if '..' in member or member.startswith('/'):
                logging.warning(f"Skipping unsafe path: {member}")
                continue
            target = extract_dir / member
            if target.suffix not in ('.json', '.csv'):
                logging.warning(f"Skipping non-JSON: {member}")
                continue
            zf.extract(member, extract_dir)

def find_messages_files(base_dir: Path) -> List[Path]:
    """Locate messages.json files in export structure."""
    return list(base_dir.rglob('messages.json'))

def parse_messages(file_path: Path) -> List[Message]:
    """Secure JSON parsing with validation."""
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            raw = json.load(f)
        if not isinstance(raw, list):
            raise ValueError("Messages must be a list")
        parsed = []
        for item in raw:
            parsed.append(Message(**item))
        return parsed
    except (json.JSONDecodeError, ValidationError, ValueError) as e:
        logging.error(f"Invalid messages file {file_path}: {e}")
        return []

def detect_threats(messages: List[Message]) -> List[Detection]:
    """Pattern-based detection for stealers (expandable to ML)."""
    detections = []
    patterns = {
        "fake_nitro": re.compile(r'(nitro|gift|free discord).*?(link|click|claim)', re.I),
        "token_grab": re.compile(r'(token|login|auth|session).*?(grab|steal|extract)', re.I),
        "wallet_drain": re.compile(r'(wallet|crypto|bitcoin|eth).*?(connect|transfer|approve)', re.I),
        "malicious_link": re.compile(r'(bit\.ly|tinyurl|t\.co|goo\.gl).*', re.I),
        "executable_attach": re.compile(r'\.(exe|bat|js|vbs|ps1|dll)$', re.I)
    }

    for msg in messages:
        for pat_name, regex in patterns.items():
            if regex.search(msg.Contents):
                iocs = extract_iocs(msg.Contents + ' ' + json.dumps(msg.Attachments))
                detections.append(Detection(
                    message_id=msg.ID,
                    pattern=pat_name,
                    description=f"Detected {pat_name} pattern in message",
                    iocs=iocs
                ))
            for attach in msg.Attachments:
                filename = attach.get('filename', '')
                if regex.search(filename):
                    detections.append(Detection(
                        message_id=msg.ID,
                        pattern=pat_name,
                        description=f"Detected {pat_name} in attachment {filename}",
                        iocs=[IOC(type='file', value=filename, risk=80)]
                    ))
    return detections

def extract_iocs(text: str) -> List[IOC]:
    """Extract IOCs with risk scoring."""
    iocs = []
    # URLs
    urls = re.findall(r'https?://[^\s<>"{}|\\^`\[\]]+', text)
    for url in urls:
        risk = 50 if re.match(r'(bit\.ly|tinyurl)', url) else 30
        iocs.append(IOC(type='url', value=url, risk=risk))
    # Wallets (basic regex)
    wallets = re.findall(r'(bc1|[13])[A-HJ-NP-Z0-9]{26,35}', text)  # BTC example
    for w in wallets:
        iocs.append(IOC(type='wallet', value=w, risk=70))
    # Files
    files = re.findall(r'[\w\.-]+?\.(exe|bat|js|vbs|ps1|dll)', text)
    for f in files:
        iocs.append(IOC(type='file', value=f[0], risk=80))
    return iocs

def generate_report(detections: List[Detection], total_messages: int) -> TriageReport:
    """Aggregate detections into report with scoring/playbooks."""
    risk_score = min(100, sum(d.risk for d in [ioc for det in detections for ioc in det.iocs]) // max(1, len(detections)))
    playbooks = ["Scan device with EDR/AV", "Revoke Discord tokens/sessions", "Change passwords", "Report to Discord support"]
    if any("wallet" in str(d.iocs) for d in detections):
        playbooks += ["Freeze crypto wallets", "Monitor transactions"]
    if risk_score > 70:
        playbooks.insert(0, "Immediate isolation recommended")
    summary = f"{len(detections)} threats detected in {total_messages} messages – potential stealer campaign."
    return TriageReport(total_messages=total_messages, detections=detections, risk_score=risk_score, playbooks=playbooks, summary=summary)

def main():
    parser = argparse.ArgumentParser(description="CyberDudeBivash Discord Threat Detector & Triage Tool")
    parser.add_argument("input_file", help="Path to Discord export ZIP or JSON file")
    parser.add_argument("--output", "-o", default="discord_threat_report.json", help="Output report file")
    args = parser.parse_args()

    input_path = Path(args.input_file)
    temp_dir = Path("temp_extract") if input_path.suffix == '.zip' else None

    try:
        if temp_dir:
            temp_dir.mkdir(exist_ok=True)
            safe_extract_zip(input_path, temp_dir)
            messages_files = find_messages_files(temp_dir)
        else:
            messages_files = [input_path] if input_path.suffix == '.json' else []

        if not messages_files:
            logging.error("No messages.json found")
            return

        all_messages = []
        for mf in messages_files:
            all_messages.extend(parse_messages(mf))
        logging.info(f"Parsed {len(all_messages)} messages securely")

        detections = detect_threats(all_messages)
        report = generate_report(detections, len(all_messages))

        print("\n🚨 Discord Threat Triage Report 🚨\n")
        print(f"Summary: {report.summary}")
        print(f"Risk Score: {report.risk_score}/100")
        print("Detections:")
        for d in report.detections:
            print(f"  - Message {d.message_id}: {d.description}")
            for ioc in d.iocs:
                print(f"    • IOC: {ioc.type} - {ioc.value} (Risk: {ioc.risk})")
        print("\nRecommended Playbooks:")
        for p in report.playbooks:
            print(f"  • {p}")

        with open(args.output, 'w') as f:
            json.dump(report.model_dump(), f, indent=2)
        logging.info(f"Report saved to {args.output}")

    except Exception as e:
        logging.error(f"Critical error: {e}")
    finally:
        if temp_dir and temp_dir.exists():
            for file in temp_dir.rglob('*'):
                file.unlink(missing_ok=True)
            temp_dir.rmdir()

if __name__ == "__main__":
    main()