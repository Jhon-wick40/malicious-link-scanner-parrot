#!/usr/bin/env python3
"""malicious_url_checker.py
Heuristic + optional VirusTotal / Google Safe Browsing checks.
Run: python3 malicious_url_checker.py urls.txt
Outputs detailed JSON to output/malicious_check_results.json
"""
import sys, os, re, json, socket, urllib.parse, requests
from collections import defaultdict

# Config
TIMEOUT = 8
MAX_REDIRECTS = 5
SUSPICIOUS_KEYWORDS = [
    'login', 'verify', 'update', 'secure', 'bank', 'confirm', 'password',
    'account', 'paypal', 'signin', 'invoice'
]
SHORTENER_DOMAINS = set([
    "bit.ly","goo.gl","t.co","tinyurl.com","ow.ly","bitly.com","is.gd","buff.ly"
])

VT_API = os.getenv("VIRUSTOTAL_API_KEY")
GSB_API = os.getenv("GSB_API_KEY")

def normalize_url(u):
    if not re.match(r'https?://', u):
        u = 'http://' + u
    return u.strip()

def get_redirect_chain(url):
    try:
        r = requests.get(url, timeout=TIMEOUT, allow_redirects=True)
        chain = [resp.url for resp in r.history] + [r.url]
        return chain, r.status_code, r.headers
    except Exception as e:
        return [], None, {"error": str(e)}

def dns_resolves(host):
    try:
        ips = socket.gethostbyname_ex(host)[2]
        return ips
    except:
        return []

def heuristic_score(url, parsed):
    score = 0
    host = parsed.hostname or ""
    
    # punycode domain
    if host.startswith("xn--"): score += 3
    
    # long URL
    if len(url) > 200: score += 2
    
    # many subdomains
    if host.count('.') > 3: score += 1
    
    # IP in host
    if host and re.match(r'^\d+\.\d+\.\d+\.\d+$', host): score += 3
    
    # suspicious keywords in path or domain
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in url.lower(): score += 2  # make keyword match stronger
    
    # shortener
    if host in SHORTENER_DOMAINS: score += 2
    
    # check for suspicious subdomain tricks like paypal.com.fake-phish.com
    domain_parts = host.split('.') if host else []
    if len(domain_parts) >= 3:
        if domain_parts[-2] in SUSPICIOUS_KEYWORDS:  # e.g., paypal.com in subdomain
            score += 3
    
    return score

def vt_lookup(url):
    if not VT_API:
        return None
    try:
        headers = {"x-apikey": VT_API}
        resp = requests.get("https://www.virustotal.com/api/v3/urls", params={"url": url}, headers=headers, timeout=10)
        return resp.json()
    except Exception as e:
        return {"error": str(e)}

def gsb_lookup(url):
    if not GSB_API:
        return None
    try:
        endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        payload = {
            "client": {"clientId": "malicious-url-checker", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE","SOCIAL_ENGINEERING","UNWANTED_SOFTWARE","POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }
        r = requests.post(endpoint, params={"key": GSB_API}, json=payload, timeout=10)
        return r.json()
    except Exception as e:
        return {"error": str(e)}

def make_serializable(obj):
    """Convert non-JSON-serializable objects to strings/dicts/lists."""
    if isinstance(obj, dict):
        return {k: make_serializable(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [make_serializable(i) for i in obj]
    elif hasattr(obj, "items"):  # CaseInsensitiveDict or similar
        return {k: make_serializable(v) for k, v in obj.items()}
    elif isinstance(obj, bytes):
        return obj.decode(errors="ignore")
    elif obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    else:
        return str(obj)

def assess(url):
    out = defaultdict(lambda: None)
    u = normalize_url(url)
    out["input_url"] = url
    out["normalized"] = u
    parsed = urllib.parse.urlparse(u)
    out["parsed"] = {"scheme": parsed.scheme, "host": parsed.hostname, "path": parsed.path}
    
    chain, status, headers = get_redirect_chain(u)
    out["redirect_chain"] = chain
    out["status_code"] = status
    # convert headers to JSON-friendly dict
    out["headers"] = dict(headers.items()) if hasattr(headers, "items") else headers
    
    out["resolved_ips"] = dns_resolves(parsed.hostname or "")
    out["heuristic_score"] = heuristic_score(u, parsed)
    out["heuristic_verdict"] = ("malicious" if out["heuristic_score"] >= 6 else
                                "suspicious" if out["heuristic_score"] >= 3 else "clean")
    
    if VT_API:
        out["virustotal"] = vt_lookup(u)
    if GSB_API:
        out["google_safebrowsing"] = gsb_lookup(u)
    
    return out

def main(file_path):
    results = []
    os.makedirs("output", exist_ok=True)
    
    with open(file_path, 'r', encoding='utf-8') as f:
        for line in f:
            url = line.strip()
            if not url:
                continue
            try:
                r = assess(url)
                results.append(r)
                print(json.dumps({
                    "url": url, 
                    "verdict": r["heuristic_verdict"], 
                    "score": r["heuristic_score"]
                }))
            except Exception as ex:
                print(json.dumps({"url": url, "error": str(ex)}))
    
    # Save JSON safely
    with open(os.path.join("output", "malicious_check_results.json"), "w", encoding='utf-8') as out:
        json.dump(make_serializable(results), out, indent=2)
    
    print("Detailed results saved to output/malicious_check_results.json")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 malicious_url_checker.py urls.txt")
        sys.exit(1)
    main(sys.argv[1])

