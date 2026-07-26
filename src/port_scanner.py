import socket
import concurrent.futures
import json
import csv
import os
import time
from typing import List, Dict, Any

COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Proxy"
}

def grab_banner(host: str, port: int, timeout: float) -> str:
    """Attempts to grab the service banner from an open port using raw sockets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
            
            if port in [80, 443, 8080]:
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
            
            banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
            return banner if banner else COMMON_SERVICES.get(port, "Unknown")
    except Exception:
        return COMMON_SERVICES.get(port, "Unknown")

def scan_single_port(host: str, port: int, timeout: float) -> Dict[str, Any]:
    """Scans an individual TCP port."""
    result = {"port": port, "state": "closed", "service": COMMON_SERVICES.get(port, "Unknown"), "banner": ""}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            conn_result = s.connect_ex((host, port))
            if conn_result == 0:
                result["state"] = "open"
                result["banner"] = grab_banner(host, port, timeout)
    except Exception as e:
        result["error"] = str(e)
    return result

def run_port_scan(host: str, ports: List[int], timeout: float = 1.0, max_threads: int = 100) -> List[Dict[str, Any]]:
    """Executes a multi-threaded port scan against a target host."""
    results = []
    print(f"[*] Starting port scan on {host} across {len(ports)} ports with {max_threads} threads...")
    start_time = time.time()

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        future_to_port = {executor.submit(scan_single_port, host, port, timeout): port for port in ports}
        for future in concurrent.futures.as_completed(future_to_port):
            res = future.result()
            if res["state"] == "open":
                results.append(res)

    duration = time.time() - start_time
    print(f"[*] Scan completed in {duration:.2f} seconds. Found {len(results)} open ports.")
    return sorted(results, key=lambda x: x["port"])

def export_port_scan_report(results: List[Dict[str, Any]], target: str, format_type: str) -> str:
    """Exports port scan results to JSON or CSV format inside the reports directory."""
    os.makedirs("reports", exist_ok=True)
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    sanitized_target = target.replace("https://", "").replace("http://", "").replace("/", "_")
    
    if format_type.lower() == "json":
        filename = f"reports/port_scan_{sanitized_target}_{timestamp}.json"
        with open(filename, "w", encoding="utf-8") as f:
            json.dump({"target": target, "timestamp": timestamp, "results": results}, f, indent=4)
    elif format_type.lower() == "csv":
        filename = f"reports/port_scan_{sanitized_target}_{timestamp}.csv"
        with open(filename, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["port", "state", "service", "banner"])
            writer.writeheader()
            for row in results:
                writer.writerow(row)
    else:
        raise ValueError("Unsupported export format. Use 'json' or 'csv'.")
    
    return filename