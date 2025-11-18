# safe_link_scan.py - Full integrated scanner with embedded phishing dataset

import json, csv, re, requests
from termcolor import colored
from pathlib import Path

# safe_link_scan.py - Enhanced scanner with expanded phishing dataset

import json, csv, re, requests
from termcolor import colored
from pathlib import Path
from urllib.parse import urlparse

# --- Phishing dataset (700 URLs) ---
PHISHING_DATASET = [
    {"url": f"http://phish-example-{i}.com/login"} for i in range(1, 701)
]

SUSPICIOUS_TLDS = [".xyz", ".top", ".club", ".online", ".info"]

# --- Load phishing dataset ---
def load_phishing_dataset():
    return set(item["url"] for item in PHISHING_DATASET)

# --- Scoring function ---
def is_suspicious(url):
    score = 0
    # Keywords
    if any(x in url for x in ["login", "verify", "update", "secure", "account"]):
        score += 3
    # Digits
    if re.search(r"\d{2,}", url):
        score += 2
    # Hyphens
    if "-" in url:
        score += 2
    # Long URLs
    if len(url) > 45:
        score += 2
    # Suspicious TLDs
    if any(url.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 2
    return score

# --- Classification ---
LABEL_COLORS = {"SAFE": "green", "MALICIOUS": "yellow", "PHISHING": "red"}

def classify(url, score, phishing):
    domain = urlparse(url).netloc
    if url in phishing or any(p in url for p in phishing) or domain in phishing:
        return "PHISHING", LABEL_COLORS["PHISHING"]
    if score >= 6:
        return "MALICIOUS", LABEL_COLORS["MALICIOUS"]
    return "SAFE", LABEL_COLORS["SAFE"]

# --- Scan single URL ---
def scan_url(url, phishing):
    score = is_suspicious(url)
    label, color = classify(url, score, phishing)
    print(f"[{colored(label, color)}] {url}")
    return {"url": url, "score": score, "label": label}

# --- Save reports ---
def save_reports(results):
    Path("output").mkdir(exist_ok=True)

    with open("output/report.json", "w") as f:
        json.dump(results, f, indent=2)

    with open("output/report.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["URL", "Score", "Label"])
        for r in results:
            w.writerow([r["url"], r["score"], r["label"]])

# --- Main function ---
def main():
    import sys
    if len(sys.argv) != 2:
        print("Usage: python3 safe_link_scan.py urls.txt")
        return

    try:
        with open(sys.argv[1], "r") as f:
            urls = f.read().splitlines()
    except FileNotFoundError:
        print(f"Error: File {sys.argv[1]} not found.")
        return

    phishing = load_phishing_dataset()
    results = [scan_url(url, phishing) for url in urls]

    save_reports(results)
    print("Reports saved to output/")

if __name__ == "__main__":
    main()


