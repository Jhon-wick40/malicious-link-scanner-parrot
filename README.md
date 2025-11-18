# Malicious Link Scanner (Parrot OS)
Lightweight Parrot-OS-ready project with two CLI Python tools:
1. `malicious_url_checker.py` - heuristic + optional VirusTotal / Google Safe Browsing checks.
2. `safe_link_scan.py` - deeper page crawling, TLS checks, and content analysis.

## Setup (Parrot OS / Debian based)
```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
chmod +x *.py
```

## Usage
Put URLs (one per line) in `urls.txt`, then:
```bash
# heuristic checker (optional: set VIRUSTOTAL_API_KEY / GSB_API_KEY env vars)
python3 malicious_url_checker.py urls.txt

# deeper scan
python3 safe_link_scan.py urls.txt

# outputs are saved in the output/ folder
ls output/
```
## Notes
- These tools respect rate limits of external APIs; do not run them aggressively against sites you don't own.
- If you provide API keys, keep them secret (do not commit).
