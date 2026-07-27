import argparse
import sys
import os
import getpass
from colorama import init, Fore, Style

init(autoreset=True)

from src.port_scanner import run_port_scan, export_port_scan_report
from src.fuzzer import run_fuzzer, export_fuzz_report
from src.web_vuln import audit_security_headers, audit_reflected_xss, audit_open_redirect, export_vuln_report
from src.recon import run_reconnaissance, export_recon_report

MASTER_KEY = "PySecKitSecure2026!"

def authenticate_user():
    """Restricts tool access via a master passphrase or environment variable."""
    env_key = os.environ.get("PYSECKIT_AUTH_KEY")
    if env_key:
        if env_key == MASTER_KEY:
            print(f"{Fore.GREEN}[+] Authentication successful via environment variable.")
            return True
        else:
            print(f"{Fore.RED}[!] Authentication failed: Invalid environment key.")
            sys.exit(1)
    
    print(f"{Fore.CYAN}[*] PySecKit Security Gate: Authorization Required.")
    user_input = getpass.getpass(prompt="Enter Master Security Key: ")
    if user_input == MASTER_KEY:
        print(f"{Fore.GREEN}[+] Access Granted.")
        return True
    else:
        print(f"{Fore.RED}[!] Access Denied: Incorrect master key.")
        sys.exit(1)

def parse_ports(port_str: str) -> list:
    """Parses custom port ranges or comma-separated lists (e.g., 80,443,1000-1024)."""
    ports = []
    parts = port_str.split(",")
    for part in parts:
        if "-" in part:
            start, end = map(int, part.split("-"))
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    return sorted(list(set(ports)))

def main():
    authenticate_user()

    parser = argparse.ArgumentParser(
        description=f"{Fore.CYAN}PySecKit: Enterprise-Grade Modular CLI Security Toolkit{Style.RESET_ALL}",
        formatter_class=argparse.RawTextHelpFormatter
    )
    subparsers = parser.add_subparsers(dest="command", required=True, help="Toolkit Subcommands")

    # 1. Port Scanner
    parser_scan = subparsers.add_parser("scan", help="Run multi-threaded TCP port scan and banner grabbing.")
    parser_scan.add_argument("-t", "--target", required=True, help="Target IP address or domain.")
    parser_scan.add_argument("-p", "--ports", default="1-1024", help="Port range/list (e.g., 22,80,443 or 1-1000).")
    parser_scan.add_argument("--timeout", type=float, default=1.0, help="Socket timeout in seconds.")
    parser_scan.add_argument("--threads", type=int, default=100, help="Number of concurrent worker threads.")
    parser_scan.add_argument("-o", "--output", choices=["json", "csv"], help="Export format.")

    # 2. Fuzzer
    parser_fuzz = subparsers.add_parser("fuzz", help="Run HTTP request fuzzer.")
    parser_fuzz.add_argument("-u", "--url", required=True, help="Target URL (use FUZZ as placeholder).")
    parser_fuzz.add_argument("-w", "--wordlist", required=True, help="Path to wordlist file.")
    parser_fuzz.add_argument("-m", "--method", default="GET", choices=["GET", "POST"], help="HTTP method.")
    parser_fuzz.add_argument("-H", "--header", help="Custom HTTP header (e.g. 'Cookie: name=value')", type=str)
    parser_fuzz.add_argument("--delay", type=float, default=0.0, help="Delay between requests in seconds.")
    parser_fuzz.add_argument("-o", "--output", choices=["json", "csv"], help="Export format.")

    # 3. Web Vulnerability Auditor
    parser_vuln = subparsers.add_parser("vuln", help="Audit web vulnerabilities (XSS, Open Redirect, Headers).")
    parser_vuln.add_argument("-u", "--url", required=True, help="Target URL endpoint.")
    parser_vuln.add_argument("--all", action="store_true", help="Run all vulnerability checks.")
    parser_vuln.add_argument("-o", "--output", choices=["json", "csv"], help="Export format.")

    # 4. Reconnaissance
    parser_recon = subparsers.add_parser("recon", help="Automated web reconnaissance (robots.txt, sitemap, fingerprint).")
    parser_recon.add_argument("-u", "--url", required=True, help="Target URL base.")
    parser_recon.add_argument("-o", "--output", choices=["json", "csv"], help="Export format.")

    # 5. Full Security Assessment (Run All)
    parser_full = subparsers.add_parser("full", help="Run full automated assessment (scan, recon, vuln, fuzz).")
    parser_full.add_argument("-t", "--target", required=True, help="Target host/domain (e.g. unilesa.edu.ng).")
    parser_full.add_argument("-w", "--wordlist", help="Optional wordlist path for fuzzing.")
    parser_full.add_argument("-o", "--output", choices=["json", "csv"], default="json", help="Export format.")

    args = parser.parse_args()

    print(f"{Fore.YELLOW}=== PySecKit Execution Started ==={Style.RESET_ALL}")

    try:
        if args.command == "scan":
            ports = parse_ports(args.ports)
            results = run_port_scan(args.target, ports, args.timeout, args.threads)
            for r in results:
                print(f"{Fore.GREEN}[OPEN] Port {r['port']} ({r['service']}) -> Banner: {r['banner']}{Style.RESET_ALL}")
            if args.output:
                path = export_port_scan_report(results, args.target, args.output)
                print(f"{Fore.CYAN}[*] Report saved to: {path}")

        elif args.command == "fuzz":
            custom_headers = {}
            if args.header and ":" in args.header:
                k, v = args.header.split(":", 1)
                custom_headers[k.strip()] = v.strip()

            results = run_fuzzer(args.url, args.wordlist, args.method, headers=custom_headers, delay=args.delay)
            if args.output:
                path = export_fuzz_report(results, args.url, args.output)
                print(f"{Fore.CYAN}[*] Report saved to: {path}")

        elif args.command == "vuln":
            headers_audit = audit_security_headers(args.url)
            xss_findings = audit_reflected_xss(args.url)
            redirect_findings = audit_open_redirect(args.url)

            combined = {
                "target": args.url,
                "findings": headers_audit.get("findings", []) + xss_findings + redirect_findings
            }

            print(f"\n{Fore.GREEN}--- Vulnerability Audit Summary ---")
            for f in combined["findings"]:
                sev = f.get("severity", "Info")
                color = Fore.RED if sev == "High" else (Fore.YELLOW if sev == "Medium" else Fore.BLUE)
                print(f"{color}[{sev}] {f.get('vulnerability')}: {f.get('description', '')}")

            if args.output:
                path = export_vuln_report(combined, args.url, args.output)
                print(f"{Fore.CYAN}[*] Report saved to: {path}")

        elif args.command == "recon":
            recon_data = run_reconnaissance(args.url)
            print(f"\n{Fore.GREEN}--- Reconnaissance Summary ---")
            print(f"Server: {recon_data['fingerprint'].get('server')}")
            print(f"Robots.txt Status: {recon_data['robots_txt'].get('status')}")
            print(f"Sitemap Status: {recon_data['sitemap_xml'].get('status')}")
            
            if args.output:
                path = export_recon_report(recon_data, args.url, args.output)
                print(f"{Fore.CYAN}[*] Report saved to: {path}")

        elif args.command == "full":
            base_url = f"https://{args.target}" if not args.target.startswith("http") else args.target
            clean_host = args.target.replace("https://", "").replace("http://", "").split("/")[0]

            print(f"\n{Fore.MAGENTA}--- [1/4] Running Port Scan ---{Style.RESET_ALL}")
            ports = parse_ports("21,22,25,53,80,443,8080,8443")
            scan_results = run_port_scan(clean_host, ports)
            export_port_scan_report(scan_results, clean_host, args.output)

            print(f"\n{Fore.MAGENTA}--- [2/4] Running Reconnaissance ---{Style.RESET_ALL}")
            recon_results = run_reconnaissance(base_url)
            export_recon_report(recon_results, base_url, args.output)

            print(f"\n{Fore.MAGENTA}--- [3/4] Running Web Vulnerability Audit ---{Style.RESET_ALL}")
            headers_audit = audit_security_headers(base_url)
            xss_findings = audit_reflected_xss(base_url)
            redirect_findings = audit_open_redirect(base_url)
            combined_vulns = {
                "target": base_url,
                "findings": headers_audit.get("findings", []) + xss_findings + redirect_findings
            }
            export_vuln_report(combined_vulns, base_url, args.output)

            if args.wordlist and os.path.exists(args.wordlist):
                print(f"\n{Fore.MAGENTA}--- [4/4] Running Endpoint Fuzzer ---{Style.RESET_ALL}")
                fuzz_results = run_fuzzer(f"{base_url}/FUZZ", args.wordlist)
                export_fuzz_report(fuzz_results, base_url, args.output)
            else:
                print(f"\n{Fore.YELLOW}[!] Skipping Fuzzer: No wordlist provided or file not found.{Style.RESET_ALL}")

            print(f"\n{Fore.CYAN}[*] All audit reports successfully saved to the 'reports/' folder!{Style.RESET_ALL}")

    except Exception as e:
        print(f"{Fore.RED}[!] Execution Error: {e}")
        sys.exit(1)

    print(f"{Fore.YELLOW}=== PySecKit Execution Completed ==={Style.RESET_ALL}")

if __name__ == "__main__":
    main()