# safe_link_scan.py - Full integrated scanner with embedded phishing dataset

import json, csv, re, requests
from termcolor import colored
from pathlib import Path


PHISHING_DATASET = [
    {"url": f"http://phish-example-{i}.com/login"} for i in range(1, 501)
]

def load_phishing_dataset():
    return set(item["url"] for item in PHISHING_DATASET)

def is_suspicious(url):
    score = 0
    if any(x in url for x in ["login", "verify", "update", "secure", "account"]):
        score += 3
    if re.search(r"\d{2,}", url):
        score += 2
    if "-" in url:
        score += 2
    if len(url) > 45:
        score += 1
    return score

def classify(url, score, phishing):
    if url in phishing:
        return "PHISHING", "red"
    if score >= 6:
        return "MALICIOUS", "yellow"
    return "SAFE", "green"

def scan_url(url, phishing):
    score = is_suspicious(url)
    label, color = classify(url, score, phishing)
    print(f"[{colored(label, color)}] {url}")
    return {"url": url, "score": score, "label": label}

def save_reports(results):
    Path("output").mkdir(exist_ok=True)

    with open("output/report.json", "w") as f:
        json.dump(results, f, indent=2)

    with open("output/report.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["URL", "Score", "Label"])
        for r in results:
            w.writerow([r["url"], r["score"], r["label"]])

def main():
    import sys
    if len(sys.argv) != 2:
        print("Usage: python3 safe_link_scan.py urls.txt")
        return

    urls = open(sys.argv[1]).read().splitlines()
    phishing = load_phishing_dataset()

    results = []
    for url in urls:
        results.append(scan_url(url, phishing))

    save_reports(results)
    print("Reports saved to output/")

if __name__ == "__main__":
    main()
