import requests
import re
import time
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
from bs4 import BeautifulSoup
from collections import defaultdict
from colorama import init


BLUE = '\033[34m'
GREEN = '\033[92m'
RED = '\033[31m'
YELLOW = "\033[33m"
LINK = "\033[94m"
RESET = "\033[0;0m"

init()

HEADERS = {
    "User-Agent": "PySecToolkit-SQL-Auditor/1.0"
}

TIMEOUT = 10

SQL_ERRORS = {
    "MySQL": [
        "you have an error in your sql syntax",
        "mysql_fetch",
        "mysqli_",
        "warning: mysql"
    ],
    "PostgreSQL": [
        "postgresql query failed",
        "pg_query",
        "unterminated quoted string"
    ],
    "Microsoft SQL Server": [
        "unclosed quotation mark",
        "sql server",
        "microsoft ole db provider"
    ],
    "Oracle": [
        "ora-",
        "oracle error"
    ],
    "SQLite": [
        "sqlite_error",
        "sqlite3.operationalerror",
        "near \"select\": syntax error"
    ]
}

FINDINGS = []

def banner():
    print("=" * 60)
    print("          PySecToolkit - SQL Injection Auditor")
    print("=" * 60)

def normalize_url(url):
    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        raise ValueError("Invalid URL")
    return url

def add_finding(category, detail, evidence):
    FINDINGS.append({
        "category": category,
        "detail": detail,
        "evidence": evidence
    })

def detect_sql_errors(content):
    detected = []
    content = content.lower()
    for database, errors in SQL_ERRORS.items():
        for error in errors:

            if error in content:
                detected.append(database)
                break
    return detected

def analyze_page(url, session):
    print("\n[*] Fetching target page...")
    try:
        response = session.get(
            url,
            timeout=TIMEOUT
        )
        print(f"[+] Status Code: {response.status_code}")
        errors = detect_sql_errors(response.text)
        if errors:
            for database in errors:
                add_finding(
                    "HIGH",
                    f"Database error disclosure: {database}",
                    f"Database error signature found at {url}"
                )
        else:
            print("[+] No visible SQL error signatures found.")
        return response
    except requests.RequestException as error:
        print(f"[-] Request failed: {error}")
        return None

def discover_get_parameters(url):
    parsed = urlparse(url)
    parameters = parse_qsl(
        parsed.query,
        keep_blank_values=True
    )
    print("\n[+] GET Parameters:")
    if not parameters:
        print("    No GET parameters found.")
    for key, value in parameters:
        print(f"    {key} = {value}")
    return parameters

def discover_forms(response):
    soup = BeautifulSoup(
        response.text,
        "html.parser"
    )
    forms = soup.find_all("form")
    print(f"\n[+] Forms Found: {len(forms)}")
    discovered = []
    for index, form in enumerate(forms, 1):
        action = form.get("action") or response.url
        method = form.get("method", "get").lower()
        fields = []
        for element in form.find_all(
            ["input", "textarea", "select"]
        ):
            name = element.get("name")
            if not name:
                continue
            input_type = element.get("type", "text").lower()

            fields.append({
                "name": name,
                "type": input_type
            })
        print(f"\n[*] Form #{index}")
        print(f"    Action: {action}")
        print(f"    Method: {method.upper()}")
        for field in fields:
            print(
                f"    Field: {field['name']} "
                f"({field['type']})"
            )
        discovered.append({
            "action": action,
            "method": method,
            "fields": fields
        })
    return discovered

def final_report():
    print("\n")
    print("=" * 60)
    print("              SQL INJECTION REPORT")
    print("=" * 60)
    if not FINDINGS:
        print("\n[+] No SQL Injection indicators detected.")
    for index, finding in enumerate(FINDINGS, 1):
        print(
            f"\n[{index}] [{finding['category']}] "
            f"{finding['detail']}"
        )
        print(f"    Evidence: {finding['evidence']}")
    print("\n[+] Total Findings:", len(FINDINGS))
    high = sum(
        1 for item in FINDINGS
        if item["category"] == "HIGH"
    )
    if high:
        print(
            "[!] Conclusion: Database error disclosures "
            "were detected. Manual security assessment is required."
        )
    else:
        print(
            "[+] Conclusion: No visible SQL error disclosures "
            "were detected. This does not prove SQL Injection "
            "is absent."
        )
    print("=" * 60)

def main():
    FINDINGS.clear()
    banner()
    target = input("\n[?] Enter target URL: ").strip()
    if not target:
        print("[-] URL cannot be empty.")
        return
    try:
        target = normalize_url(target)
        session = requests.Session()
        session.headers.update(HEADERS)
        print(f"\n[+] Target: {target}")
        response = analyze_page(target, session)
        if response is None:
            return
        discover_get_parameters(response.url)
        discover_forms(response)
        final_report()
        session.close()
    except ValueError as error:
        print(f"[-] {error}")
    except KeyboardInterrupt:
        print("\n[-] Scan interrupted.")