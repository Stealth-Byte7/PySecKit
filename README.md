# Quick start GUide 

# 1. Clone Repository & Navigate to Directory
git clone https://github.com/Stealth-Byte7/PySecKit.git
cd PySecKit

# 2. Create & Activate Virtual Environment
python3 -m venv venv
source venv/bin/activate

# 3. Install Dependencies
pip install -r requirements.txt

# 4. Set Authorization Environment Variable (Required)
export PYSECKIT_AUTH_KEY="PySecKitSecure2026"

# 5. Usage Examples

#  Reconnaissance
python pyseckit.py recon -u "https://example.com" -o json

#  Vulnerability Audit
python pyseckit.py vuln -u "https://example.com" -o json

# Authenticated Endpoint Fuzzer
python pyseckit.py fuzz -u "https://example.com/FUZZ" -w wordlist.txt -H "Cookie: session_token_here" -o csv

#  Port Scanner
python pyseckit.py scan -t 127.0.0.1 -p 22,80,443,8080




# PySecKit 

PySecKit is a modular, multi-threaded CLI security and reconnaissance toolkit written in Python. Built for security engineers and developers, it packs essential auditing capabilities into a clean, unified terminal interface from multi-threaded port scanning to web vulnerability checks and endpoint fuzzing.

##  Features Overview

* **TCP Port Scanner & Banner Grabber:** 
Multi-threaded socket engine (`concurrent.futures`) designed to discover open ports, extract raw service headers, and fallback on standard port-to-service maps.
* **HTTP Endpoint & Route Fuzzer:**
 Wordlist-based fuzzing with custom header injection, response timing metrics (ms), status code logging, and payload size tracking.
* **Web Vulnerability Auditor:**
 Quick scanning for missing critical HTTP security headers (CSP, HSTS, X-Frame-Options, etc.), reflected XSS entry points, and open redirect vectors.
* **Automated Web Recon:**
 Extracts disallowed paths from `robots.txt`, parses `sitemap.xml` structures, and fingerprints web server technologies.
* **Standardized Reporting:**
 Automatically exports audit results into timestamped `.json` or `.csv` files inside a designated `reports/` folder.
* **Built-in Security Gate:**
 Master key authentication check to restrict unauthorized usage in terminal environments.

---

##  Project Architecture


PySecKit/
├── src/
│   __init__.py          # Package initialization
│    port_scanner.py      # TCP port scanner & banner grabber
│   fuzzer.py            # HTTP request fuzzer
│   web_vuln.py          # Reflected XSS, Open Redirect, & header checks
│    recon.py             # robots.txt, sitemap parsing, & server fingerprinting
├── reports/                 # Output folder for generated scan reports
├── pyseckit.py              # Main CLI entry point & argument parser
├── requirements.txt         # Dependencies list
├── .gitignore               # Environment and log exclusions
└── README.md                # Project documentation

# Clone the repository
git clone [https://github.com/Stealth-Byte7/PySecKit.git]

# Activate your Python or Conda environment
conda create -n pyseckit python=3.11 -y
conda activate pyseckit

# Install dependencies

PySecKit includes an explicit authentication step. Set your key as an environment variable before running:
pip install -r requirements.txt
export PYSECKIT_AUTH_KEY="PySecKitSecure2026!"


# USAGE EXAMPLES 
port scan : python pyseckit.py scan -t 127.0.0.1 -p 22,80,443,3306 -o json
Automated Web Recon: python pyseckit.py recon -u "[https://example.com](https://example.com)" -o json
Vulnerability Audit: python pyseckit.py vuln -u "[https://example.com/search?q=test](https://example.com/search?q=test)" --all -o json
HTTP Fuzzer: python pyseckit.py fuzz -u "[https://example.com/FUZZ](https://example.com/FUZZ)" -w wordlist.txt -o csv

 # License & Legal Disclaimer
 PySecKit was created for authorized security assessments, educational research, and defensive auditing. Scanning or testing targets without explicit written consent is illegal and strictly prohibited. The author assumes no liability for unauthorized usage or collateral damage caused by this toolkit.