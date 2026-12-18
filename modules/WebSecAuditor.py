import requests
import ssl
import socket
import re
from urllib.parse import urlparse
from datetime import datetime, timezone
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
    "User-Agent": "PySecToolkit-Security-Auditor/1.0"
}

FINDINGS = []
SCORE = 100

def banner():
    print("=" * 65)
    print("              PySecToolkit")
    print("           WEBSITE SECURITY AUDITOR")
    print("=" * 65)

def add_finding(severity, title, detail, deduction=0):
    global SCORE
    FINDINGS.append({
        "severity": severity,
        "title": title,
        "detail": detail,
        "deduction": deduction
    })
    SCORE -= deduction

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
        raise ValueError("Invalid website URL")
    return url

def check_ssl(hostname, port=443):
    print("\n[+] Checking SSL/TLS...")
    try:
        context = ssl.create_default_context()
        with socket.create_connection(
            (hostname, port), timeout=5
        ) as sock:
            with context.wrap_socket(
                sock, server_hostname=hostname
            ) as secure_sock:
                cert = secure_sock.getpeercert()
                print("[+] TLS Connection: Valid")
                print(
                    "[+] TLS Version:",
                    secure_sock.version()
                )
                expiry = cert.get("notAfter")
                if expiry:
                    expiry_date = datetime.fromtimestamp(
                        ssl.cert_time_to_seconds(expiry),
                        tz=timezone.utc
                    )
                    now = datetime.now(timezone.utc)
                    days_left = (expiry_date - now).days
                    print(
                        f"[+] Certificate Expiry: {expiry_date}"
                    )
                    if days_left < 0:
                        add_finding(
                            "HIGH",
                            "Expired SSL Certificate",
                            "The certificate has expired.",
                            20
                        )
                    elif days_left <= 30:
                        add_finding(
                            "MEDIUM",
                            "SSL Certificate Expiring",
                            f"Certificate expires in {days_left} days.",
                            5
                        )
                return True
    except Exception as error:
        add_finding(
            "HIGH",
            "SSL/TLS Problem",
            str(error),
            20
        )
        print("[-] SSL/TLS check failed:", error)
        return False

def check_security_headers(headers):
    print("\n[+] Checking Security Headers...")
    security_headers = {
        "Content-Security-Policy": 12,
        "Strict-Transport-Security": 10,
        "X-Frame-Options": 6,
        "X-Content-Type-Options": 5,
        "Referrer-Policy": 3,
        "Permissions-Policy": 3
    }
    for header, deduction in security_headers.items():
        value = headers.get(header)
        if value:
            print(f"[OK] {header}: {value[:100]}")
        else:
            print(f"[MISSING] {header}")
            add_finding(
                "MEDIUM",
                f"Missing {header}",
                f"The {header} security header was not found.",
                deduction
            )
    csp = headers.get(
        "Content-Security-Policy", ""
    ).lower()
    if csp:
        if "unsafe-inline" in csp:
            add_finding(
                "MEDIUM",
                "Weak CSP Policy",
                "CSP contains unsafe-inline.",
                5
            )
        if "unsafe-eval" in csp:
            add_finding(
                "MEDIUM",
                "Weak CSP Policy",
                "CSP contains unsafe-eval.",
                5
            )

def check_cookies(response):
    print("\n[+] Checking Cookies...")
    cookies = response.cookies
    if not cookies:
        print("[INFO] No cookies detected.")
        return
    for cookie in cookies:
        print(f"\n[*] Cookie: {cookie.name}")
        if cookie.secure:
            print("[OK] Secure")
        else:
            print("[WARNING] Missing Secure")
            add_finding(
                "MEDIUM",
                "Cookie Missing Secure",
                f"Cookie {cookie.name} lacks Secure flag.",
                4
            )
        rest = {
            str(k).lower(): v
            for k, v in cookie._rest.items()
        }
        if "httponly" in rest:
            print("[OK] HttpOnly")
        else:
            print("[WARNING] Missing HttpOnly")
            add_finding(
                "MEDIUM",
                "Cookie Missing HttpOnly",
                f"Cookie {cookie.name} lacks HttpOnly.",
                4
            )
        same_site = rest.get("samesite")
        if same_site:
            print(f"[OK] SameSite: {same_site}")
        else:
            print("[WARNING] SameSite not detected")
            add_finding(
                "LOW",
                "Cookie Missing SameSite",
                f"Cookie {cookie.name} has no detected SameSite attribute.",
                2
            )

def check_https(original_url, response):
    print("\n[+] Checking HTTPS Configuration...")
    original = urlparse(original_url)
    final = urlparse(response.url)
    if final.scheme == "https":
        print("[OK] Final connection uses HTTPS")
    else:
        print("[WARNING] Website is not using HTTPS")

        add_finding(
            "HIGH",
            "HTTPS Not Enforced",
            "The final website connection is not HTTPS.",
            20
        )
    if original.scheme == "http":
        redirected = any(
            urlparse(item.url).scheme == "https"
            for item in response.history
        )
        if redirected:
            print("[OK] HTTP redirects to HTTPS")
        else:
            print("[WARNING] HTTP to HTTPS redirect not detected")

            add_finding(
                "MEDIUM",
                "Missing HTTPS Redirect",
                "HTTP request did not redirect to HTTPS.",
                8
            )

def check_information_disclosure(headers):
    print("\n[+] Checking Information Disclosure...")
    server = headers.get("Server")
    powered = headers.get("X-Powered-By")
    if server:
        print(f"[INFO] Server: {server}")
        if re.search(r"\d+\.\d+", server):
            add_finding(
                "LOW",
                "Server Version Disclosure",
                f"Server header reveals version: {server}",
                3
            )
    else:
        print("[INFO] Server header not exposed.")
    if powered:
        print(f"[INFO] X-Powered-By: {powered}")

        add_finding(
            "LOW",
            "Backend Information Disclosure",
            f"Backend information exposed: {powered}",
            3
        )

def check_cors(headers):
    print("\n[+] Checking CORS Configuration...")
    origin = headers.get("Access-Control-Allow-Origin")
    credentials = headers.get(
        "Access-Control-Allow-Credentials", ""
    ).lower()
    if origin:
        print(f"[INFO] Allowed Origin: {origin}")
        if origin.strip() == "*":
            print("[WARNING] Wildcard CORS detected")
            add_finding(
                "MEDIUM",
                "Wildcard CORS Policy",
                "The server allows cross-origin requests from any origin.",
                6
            )
        if credentials == "true":
            print("[INFO] Credentials allowed")
            if origin.strip() == "*":
                print(
                    "[INFO] Browsers reject wildcard origin "
                    "with credentialed CORS requests."
                )
    else:
        print("[INFO] No CORS permission header detected.")

def check_html_security(source, base_url):
    print("\n[+] Checking HTML Security...")
    mixed_content = re.findall(
        r'(?:src|href)\s*=\s*["\']http://[^"\']+',
        source,
        re.IGNORECASE
    )
    if mixed_content and urlparse(base_url).scheme == "https":
        print(
            f"[WARNING] Mixed Content references: {len(mixed_content)}"
        )
        add_finding(
            "MEDIUM",
            "Mixed Content",
            "HTTP resources were referenced by an HTTPS page.",
            8
        )
    else:
        print("[OK] No mixed content references detected.")
    forms = re.findall(
        r"<form\b[^>]*>.*?</form\s*>",
        source,
        re.IGNORECASE | re.DOTALL
    )
    print(f"[INFO] Forms detected: {len(forms)}")
    for index, form in enumerate(forms, 1):
        action = re.search(
            r'action\s*=\s*["\']([^"\']*)',
            form,
            re.IGNORECASE
        )
        method = re.search(
            r'method\s*=\s*["\']([^"\']*)',
            form,
            re.IGNORECASE
        )
        password = re.search(
            r'type\s*=\s*["\']password["\']',
            form,
            re.IGNORECASE
        )
        action_url = action.group(1) if action else ""
        method_value = (
            method.group(1).lower()
            if method else "get"
        )
        print(f"\n[*] Form #{index}")
        print(f"    Method: {method_value.upper()}")
        if password:
            print("[INFO] Password field detected")
            if method_value == "get":
                add_finding(
                    "HIGH",
                    "Password Form Uses GET",
                    f"Form #{index} may expose credentials in URLs.",
                    15
                )
            if action_url.startswith("http://"):
                add_finding(
                    "HIGH",
                    "Insecure Password Form",
                    f"Form #{index} sends password data over HTTP.",
                    15
                )
            elif (
                not action_url
                and urlparse(base_url).scheme == "http"
            ):
                add_finding(
                    "HIGH",
                    "Insecure Password Form",
                    f"Form #{index} submits to an HTTP page.",
                    15
                )
        if action_url.startswith("http://"):
            print("[WARNING] HTTP form action detected")

def calculate_score():
    global SCORE
    SCORE = max(0, min(100, SCORE))
    if SCORE >= 90:
        level = "GOOD"
    elif SCORE >= 75:
        level = "REASONABLY GOOD"
    elif SCORE >= 50:
        level = "NEEDS IMPROVEMENT"
    elif SCORE >= 25:
        level = "WEAK"
    else:
        level = "CRITICAL"
    return SCORE, level

def final_report():
    score, level = calculate_score()
    print("\n")
    print("=" * 65)
    print("                 SECURITY REPORT")
    print("=" * 65)
    print(f"\n[+] Security Score: {score}/100")
    print(f"[+] Security Level: {level}")
    counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }
    for item in FINDINGS:
        counts[item["severity"]] += 1
    print("\n[+] Findings Summary:")
    print(f"    HIGH:   {counts['HIGH']}")
    print(f"    MEDIUM: {counts['MEDIUM']}")
    print(f"    LOW:    {counts['LOW']}")
    print("\n[+] Detailed Findings:")
    if not FINDINGS:
        print("    No issues detected by available checks.")
    for index, item in enumerate(FINDINGS, 1):
        print(f"\n[{index}] [{item['severity']}] {item['title']}")
        print(f"    Detail: {item['detail']}")
    print("\n[+] Final Conclusion:")
    if counts["HIGH"] > 0:
        print(
            "    High-priority issues were detected. "
            "Immediate investigation is recommended."
        )
    elif counts["MEDIUM"] > 0:
        print(
            "    Several security improvements are recommended."
        )
    elif counts["LOW"] > 0:
        print(
            "    Only low-severity observations were detected."
        )
    else:
        print(
            "    No issues were detected by this passive audit."
        )
    print("\n[!] This score is a heuristic, not a certification.")
    print("[!] Undetected vulnerabilities may still exist.")
    print("=" * 65)

def main():
    global SCORE
    FINDINGS.clear()
    SCORE = 100
    banner()
    target = input("\n[?] Enter website URL: ").strip()
    if not target:
        print("[-] URL cannot be empty.")
        return
    try:
        url = normalize_url(target)
        parsed = urlparse(url)
        hostname = parsed.hostname
        print(f"\n[+] Target: {url}")
        print("[*] Starting Security Audit...")
        response = requests.get(
            url,
            headers=HEADERS,
            timeout=10,
            allow_redirects=True,
            verify=True
        )
        print(f"[+] HTTP Status: {response.status_code}")
        print(f"[+] Final URL: {response.url}")
        if urlparse(response.url).scheme == "https":
            check_ssl(urlparse(response.url).hostname)
        else:
            check_https(url, response)
        check_https(url, response)
        check_security_headers(response.headers)
        check_cookies(response)
        check_information_disclosure(response.headers)
        check_cors(response.headers)
        content_type = response.headers.get(
            "Content-Type", ""
        ).lower()
        if "html" in content_type:
            source = response.text[:2_000_000]
            check_html_security(source, response.url)
        else:
            print(
                "\n[INFO] HTML analysis skipped: "
                "response is not HTML."
            )
        final_report()
    except requests.exceptions.SSLError as error:
        print("\n[-] SSL Certificate Verification Failed!")
        print(f"[-] Details: {error}")
    except requests.exceptions.Timeout:
        print("\n[-] Connection timed out.")
    except requests.exceptions.ConnectionError:
        print("\n[-] Could not connect to website.")
    except requests.exceptions.RequestException as error:
        print(f"\n[-] Request Error: {error}")
    except ValueError as error:
        print(f"\n[-] Invalid URL: {error}")
    except KeyboardInterrupt:
        print("\n[-] Scan interrupted by user.")