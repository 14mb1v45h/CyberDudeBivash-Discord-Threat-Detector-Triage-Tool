 CyberDudeBivash Discord Threat Detector & Triage Tool v2026.1

**Your Cybersecurity Sentinel for Discord – Detect Stealthy Stealers Before They Strike**

A zero-trust, secure-by-design Python tool that scans Discord data exports (ZIP/JSON) for info-stealers, token grabbers, fake Nitro scams, wallet drainers, and malicious attachments. Extracts IOCs, scores risk, and generates actionable triage playbooks.

Built with enterprise-grade reliability – perfect for individuals, gamers, crypto communities, moderators, and SOC analysts.

### Features
- **Zero-Trust Security**: Full input validation (Pydantic), safe ZIP extraction, no external calls.
- **Stealer Detection**: Patterns for VVS-style threats, fake Nitro gifts, token grabs, wallet connects.
- **IOC Extraction**: URLs, suspicious shorteners, executable attachments, crypto wallets.
- **Risk Scoring & Playbooks**: Aggregate risk (0-100) + immediate response steps.
- **Stable & Reliable**: Graceful error handling, logging, temp cleanup.
- **Future-Ready**: Modular design – easy to extend with real-time webhooks & ML correlation (Pro version).

### Quick Start
1. Request your Discord data export (Settings → Privacy & Safety → Request Data).
2. Install Python 3.11+.
3. Run:
```bash
python discord_threat_detector.py path/to/your_export.zip

View console report + discord_threat_report.json.

Installation
Bashgit clone https://github.com/cyberdudebivash/discord-threat-detector.git
cd discord-threat-detector
pip install -r requirements.txt
Usage Examples
Bash# Scan ZIP export
python discord_threat_detector.py discord_export.zip --output my_report.json

# Scan single messages.json (for testing)
python discord_threat_detector.py messages.json
Roadmap

Pro: Real-time webhook monitoring
Pro: ML-powered campaign correlation (LangChain)
HTML/PDF reports & batch processing
Integration with Autonomous SOC Suite

Contributing
Pull requests welcome! Focus on new detection patterns, tests, and documentation.
Support

Issues: GitHub repository
Contact: iambivash@cyberdudebivash.com
Blog: cyberbivash.blogspot.com | cyberdudebivash-news.blogspot.com

Stay safe out there – CyberDudeBivash has your back. 
© 2026 CyberDudeBivash Pvt. Ltd. | Your Cybersecurity Sentinel