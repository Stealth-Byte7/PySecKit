import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse
import json
import csv
import os
import time
from typing import Dict, Any

def fetch_robots_txt(target_url: str) -> Dict[str, Any]:
    """Fetches and parses robots.txt for disallowed paths."""
    parsed = urlparse(target_url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    print(f"[*] Fetching robots.txt from {robots_url}...")
    
    try:
        res = requests.get(robots_url, timeout=5)
        if res.status_code == 200:
            disallowed = []
            for line in res.text.splitlines():
                if line.lower().startswith("disallow:"):
                    path = line.split(":", 1)[1].strip()
                    if path:
                        disallowed.append(path)
            return {"status": "Found", "url": robots_url, "disallowed_paths": disallowed, "raw": res.text}
        else:
            return {"status": "Not Found", "code": res.status_code}
    except requests.RequestException as e:
        return {"status": "Error", "message": str(e)}

def fetch_sitemap_xml(target_url: str) -> Dict[str, Any]:
    """Parses sitemap.xml for structural route discovery."""
    parsed = urlparse(target_url)
    sitemap_url = f"{parsed.scheme}://{parsed.netloc}/sitemap.xml"
    print(f"[*] Fetching sitemap.xml from {sitemap_url}...")

    try:
        res = requests.get(sitemap_url, timeout=5)
        if res.status_code == 200:
            soup = BeautifulSoup(res.content, "xml")
            urls = [loc.text.strip() for loc in soup.find_all("loc")]
            return {"status": "Found", "url": sitemap_url, "discovered_urls": urls}
        else:
            return {"status": "Not Found", "code": res.status_code}
    except Exception as e:
        return {"status": "Error", "message": str(e)}

def fingerprint_server(target_url: str) -> Dict[str, Any]:
    """Fingerprints web server technology and backend frameworks from HTTP headers."""
    print(f"[*] Fingerprinting headers for {target_url}...")
    try:
        res = requests.get(target_url, timeout=5)
        headers = res.headers
        
        fingerprint = {
            "server": headers.get("Server", "Unknown"),
            "powered_by": headers.get("X-Powered-By", "Unknown"),
            "asp_net": headers.get("X-AspNet-Version", "Unknown"),
            "content_type": headers.get("Content-Type", "Unknown"),
            "all_headers": dict(headers)
        }
        return fingerprint
    except requests.RequestException as e:
        return {"error": str(e)}

def run_reconnaissance(target_url: str) -> Dict[str, Any]:
    """Executes full automated web reconnaissance workflow."""
    return {
        "target": target_url,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "fingerprint": fingerprint_server(target_url),
        "robots_txt": fetch_robots_txt(target_url),
        "sitemap_xml": fetch_sitemap_xml(target_url)
    }

def export_recon_report(data: Dict[str, Any], target: str, format_type: str) -> str:
    """Exports recon reports to JSON or CSV."""
    os.makedirs("reports", exist_ok=True)
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    sanitized = target.replace("https://", "").replace("http://", "").replace("/", "_").replace(":", "_")
    
    if format_type.lower() == "json":
        filename = f"reports/recon_{sanitized}_{timestamp}.json"
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)
    elif format_type.lower() == "csv":
        filename = f"reports/recon_{sanitized}_{timestamp}.csv"
        with open(filename, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Category", "Item/Key", "Value"])
            fp = data.get("fingerprint", {})
            for k, v in fp.items():
                if k != "all_headers":
                    writer.writerow(["Fingerprint", k, v])
            for path in data.get("robots_txt", {}).get("disallowed_paths", []):
                writer.writerow(["Robots.txt Disallowed", path, ""])
            for u in data.get("sitemap_xml", {}).get("discovered_urls", []):
                writer.writerow(["Sitemap URL", u, ""])
    else:
        raise ValueError("Unsupported export format.")
    return filename