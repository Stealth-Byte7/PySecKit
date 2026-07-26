import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import json
import csv
import os
import time
from typing import List, Dict, Any

def audit_security_headers(target_url: str) -> Dict[str, Any]:
    """Audits HTTP security headers for missing configurations."""
    print(f"[*] Auditing security headers for {target_url}...")
    try:
        response = requests.get(target_url, timeout=5)
        headers = response.headers
    except requests.RequestException as e:
        return {"error": str(e)}

    required_headers = {
        "Content-Security-Policy": "Protects against XSS and injection attacks.",
        "Strict-Transport-Security": "Enforces secure (HTTP over SSL/TLS) connections.",
        "X-Frame-Options": "Protects against Clickjacking attacks.",
        "X-Content-Type-Options": "Prevents MIME-type sniffing.",
        "Referrer-Policy": "Controls how referrer information is shared."
    }

    findings = []
    for header, description in required_headers.items():
        if header not in headers:
            findings.append({
                "vulnerability": "Missing Security Header",
                "severity": "Medium",
                "header": header,
                "description": f"The '{header}' header is missing. {description}"
            })
        else:
            findings.append({
                "vulnerability": "Security Header Present",
                "severity": "Info",
                "header": header,
                "value": headers[header]
            })
    return {"target": target_url, "findings": findings}

def audit_reflected_xss(target_url: str) -> List[Dict[str, Any]]:
    """Checks for Reflected XSS vulnerability vectors."""
    print(f"[*] Testing for Reflected XSS on {target_url}...")
    xss_payload = "<script>alert('PySecKitXSS')</script>"
    findings = []
    
    parsed_url = urlparse(target_url)
    params = parse_qs(parsed_url.query)
    
    if not params:
        test_url = f"{target_url}{'&' if '?' in target_url else '?' }search={xss_payload}"
        try:
            res = requests.get(test_url, timeout=5)
            if xss_payload in res.text:
                findings.append({
                    "vulnerability": "Reflected XSS",
                    "severity": "High",
                    "vector": test_url,
                    "description": "Payload reflected unescaped in response body."
                })
        except requests.RequestException:
            pass
    else:
        for param in params:
            test_params = params.copy()
            test_params[param] = xss_payload
            query_string = urlencode(test_params, doseq=True)
            test_url = urlunparse((parsed_url.scheme, parsed_url.netloc, parsed_url.path, parsed_url.params, query_string, parsed_url.fragment))
            try:
                res = requests.get(test_url, timeout=5)
                if xss_payload in res.text:
                    findings.append({
                        "vulnerability": "Reflected XSS",
                        "severity": "High",
                        "parameter": param,
                        "vector": test_url,
                        "description": f"Parameter '{param}' reflects input without proper escaping."
                    })
            except requests.RequestException:
                pass
    return findings

def audit_open_redirect(target_url: str) -> List[Dict[str, Any]]:
    """Checks for Open Redirect vulnerabilities."""
    print(f"[*] Testing for Open Redirects on {target_url}...")
    redirect_payload = "https://evil-security-validation.com"
    redirect_params = ["next", "url", "target", "redirect", "dest", "continue", "return"]
    findings = []

    parsed_url = urlparse(target_url)
    params = parse_qs(parsed_url.query)

    for param in redirect_params:
        test_params = params.copy()
        test_params[param] = redirect_payload
        query_string = urlencode(test_params, doseq=True)
        test_url = urlunparse((parsed_url.scheme, parsed_url.netloc, parsed_url.path, parsed_url.params, query_string, parsed_url.fragment))
        try:
            res = requests.get(test_url, timeout=5, allow_redirects=False)
            if res.status_code in [301, 302, 303, 307, 308]:
                location = res.headers.get("Location", "")
                if redirect_payload in location:
                    findings.append({
                        "vulnerability": "Open Redirect",
                        "severity": "Medium",
                        "parameter": param,
                        "vector": test_url,
                        "description": f"Redirects user to arbitrary external domain via parameter '{param}'."
                    })
        except requests.RequestException:
            pass
    return findings

def export_vuln_report(data: Dict[str, Any], target: str, format_type: str) -> str:
    """Exports web vulnerability audit findings."""
    os.makedirs("reports", exist_ok=True)
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    sanitized = target.replace("https://", "").replace("http://", "").replace("/", "_").replace(":", "_")
    
    if format_type.lower() == "json":
        filename = f"reports/web_vuln_{sanitized}_{timestamp}.json"
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)
    elif format_type.lower() == "csv":
        filename = f"reports/web_vuln_{sanitized}_{timestamp}.csv"
        with open(filename, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Category", "Severity", "Detail", "Description"])
            for item in data.get("findings", []):
                writer.writerow([
                    item.get("vulnerability", ""),
                    item.get("severity", ""),
                    item.get("vector", item.get("header", "")),
                    item.get("description", "")
                ])
    else:
        raise ValueError("Unsupported export format.")
    return filename