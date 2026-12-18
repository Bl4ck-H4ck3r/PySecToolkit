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
MAGNETA = '\033[35m'
CYAN = '\033[36m'
WHITE = '\033[39m'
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
    print()
    print(BLUE+"=" * 55)
    print(RED+"          PySecToolkit - SQL Injection Auditor"+RESET)
    print(BLUE+"=" * 55)
    print(RESET)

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
    print(LINK+"\n[*] Fetching target page..."+RESET)
    try:
        response = session.get(
            url,
            timeout=TIMEOUT
        )
        print(GREEN+f"[+] Status Code: {response.status_code}"+RESET)
        errors = detect_sql_errors(response.text)
        if errors:
            for database in errors:
                add_finding(
                    "HIGH",
                    f"Database error disclosure: {database}",
                    f"Database error signature found at {url}"
                )
        else:
            print(RED+"[-] No visible SQL error signatures found."+RESET)
        return response
    except requests.RequestException as error:
        print(RED+f"[-] Request failed: {error}"+RESET)
        return None

def discover_get_parameters(url):
    parsed = urlparse(url)
    parameters = parse_qsl(
        parsed.query,
        keep_blank_values=True
    )
    print(GREEN+"\n[+] GET Parameters:"+RESET)
    if not parameters:
        print(RED+"    No GET parameters found."+RESET)
    for key, value in parameters:
        print(GREEN+f"    {key} = {value}"+RESET)
    return parameters

def discover_forms(response):
    soup = BeautifulSoup(
        response.text,
        "html.parser"
    )
    forms = soup.find_all("form")
    print(GREEN+f"\n[+] Forms Found: {len(forms)}"+RESET)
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
        print(GREEN)
        print(f"\n[*] Form #{index}")
        print(f"    Action: {action}")
        print(f"    Method: {method.upper()}")
        for field in fields:
            print(
                f"    Field: {field['name']} "
                f"({field['type']})"
            )
        print(RESET)
        discovered.append({
            "action": action,
            "method": method,
            "fields": fields
        })
    return discovered

def final_report():
    print(GREEN)
    print("=" * 60)
    print("              SQL INJECTION REPORT")
    print("=" * 60)
    print(RESET)
    if not FINDINGS:
        print(RED+"\n[-] No SQL Injection indicators detected."+GREEN)
    for index, finding in enumerate(FINDINGS, 1):
        print(GREEN)
        print(
            f"\n[{index}] [{finding['category']}] "
            f"{finding['detail']}"
        )
        print(f"    Evidence: {finding['evidence']}")
    print("\n[+] Total Findings:", len(FINDINGS))
    print(RESET)
    high = sum(
        1 for item in FINDINGS
        if item["category"] == "HIGH"
    )
    if high:
        print(YELLOW)
        print(
            "[!] Conclusion: Database error disclosures "
            "were detected. Manual security assessment is required."
        )
    else:
        print(RED)
        print(
            "[-] Conclusion: No visible SQL error disclosures "
            "were detected. This does not prove SQL Injection "
            "is absent."
        )
    print("=" * 60)
    print(RESET)

def main():
    FINDINGS.clear()
    banner()
    while 1:
        target = input("\n[?] Enter target URL (enter to exit): ").strip()
        if not target:
            print(RED+"[-] URL cannot be empty."+RESET)
            return
        try:
            target = normalize_url(target)
            session = requests.Session()
            session.headers.update(HEADERS)
            print(LINK+f"\n[*] Target: {target}"+RESET)
            response = analyze_page(target, session)
            if response is None:
                return
            discover_get_parameters(response.url)
            discover_forms(response)
            final_report()
            session.close()
        except ValueError as error:
            print(RED+f"[-] {error}"+RESET)
        except KeyboardInterrupt:
            print(RED+"\n[-] Scan interrupted."+RESET)