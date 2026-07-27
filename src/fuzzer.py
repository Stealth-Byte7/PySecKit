import requests
import json
import csv
import os
import time
from typing import List, Dict, Any

def run_fuzzer(target_url: str, wordlist_path: str, method: str = "GET", headers: Dict[str, str] = None, delay: float = 0.0) -> List[Dict[str, Any]]:
    """Performs wordlist-based endpoint/parameter fuzzing on a target HTTP service."""
    default_headers = {"User-Agent": "PySecKit-Fuzzer/1.0.0"}
    if headers:
        default_headers.update(headers)

    results = []
    if not os.path.exists(wordlist_path):
        raise FileNotFoundError(f"Wordlist file not found at: {wordlist_path}")

    with open(wordlist_path, "r", encoding="utf-8") as f:
        words = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    print(f"[*] Starting HTTP Fuzzer against {target_url} using {len(words)} payloads...")
    
    for word in words:
        if "FUZZ" in target_url:
            url = target_url.replace("FUZZ", word)
            data = None
        else:
            url = target_url
            data = {"q": word}

        start_time = time.time()
        try:
            if method.upper() == "POST":
                response = requests.post(url, headers=default_headers, data=data, timeout=5, allow_redirects=False)
            else:
                response = requests.get(url, headers=default_headers, timeout=5, allow_redirects=False)
            
            elapsed = round((time.time() - start_time) * 1000, 2)
            
            result = {
                "payload": word,
                "url": url,
                "status_code": response.status_code,
                "content_length": len(response.content),
                "response_time_ms": elapsed
            }
            results.append(result)
            print(f"[+] [{response.status_code}] Payload: {word} | Length: {len(response.content)} | Time: {elapsed}ms")
        except requests.RequestException as e:
            results.append({
                "payload": word,
                "url": url,
                "status_code": "ERROR",
                "content_length": 0,
                "response_time_ms": 0,
                "error": str(e)
            })
        
        if delay > 0:
            time.sleep(delay)

    return results

def export_fuzz_report(results: List[Dict[str, Any]], target: str, format_type: str) -> str:
    """Exports fuzzer results to JSON or CSV."""
    os.makedirs("reports", exist_ok=True)
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    sanitized = target.replace("https://", "").replace("http://", "").replace("/", "_").replace(":", "_")
    
    if format_type.lower() == "json":
        filename = f"reports/fuzzer_{sanitized}_{timestamp}.json"
        with open(filename, "w", encoding="utf-8") as f:
            json.dump({"target": target, "timestamp": timestamp, "results": results}, f, indent=4)
    elif format_type.lower() == "csv":
        filename = f"reports/fuzzer_{sanitized}_{timestamp}.csv"
        with open(filename, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["payload", "url", "status_code", "content_length", "response_time_ms"])
            writer.writeheader()
            for row in results:
                writer.writerow({k: row.get(k, "") for k in ["payload", "url", "status_code", "content_length", "response_time_ms"]})
    else:
        raise ValueError("Unsupported export format.")
    return filename