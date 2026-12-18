import requests
import re
from urllib.parse import urlparse
from datetime import datetime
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
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"
}

TECHNOLOGIES = {
    "CMS": {
        "WordPress": [
            r"wp-content",
            r"wp-includes",
            r"wordpress"
        ],
        "Joomla": [
            r"/media/system/js/",
            r"joomla"
        ],
        "Drupal": [
            r"drupal",
            r"/sites/default/files/"
        ],
        "Shopify": [
            r"cdn\.shopify\.com",
            r"shopify"
        ],
        "Wix": [
            r"wixstatic\.com",
            r"wix\.com"
        ]
    },
    "Frontend Frameworks": {
        "React": [
            r"react-dom",
            r"data-reactroot",
            r"REACT_DEVTOOLS_GLOBAL_HOOK"
        ],
        "Vue.js": [
            r"vue\.js",
            r"vue\.min\.js",
            r"data-v-[a-f0-9]+"
        ],
        "Angular": [
            r"ng-version",
            r"angular\.js",
            r"ng-app"
        ],
        "Next.js": [
            r"_next/static",
            r"NEXT_DATA"
        ],
        "Nuxt.js": [
            r"_nuxt/",
            r"NUXT"
        ]
    },
    "Libraries": {
        "jQuery": [
            r"jquery",
            r"jquery\.min\.js"
        ],
        "Bootstrap": [
            r"bootstrap\.min\.css",
            r"bootstrap\.min\.js"
        ],
        "Tailwind CSS": [
            r"tailwindcss"
        ]
    }
}

def banner():
    print("=" * 60)
    print("          PySecToolkit - Technology Detector")
    print("=" * 60)

def normalize_url(url):
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Invalid website URL")
    return url

def detect_signatures(source):
    findings = {}
    for category, technologies in TECHNOLOGIES.items():
        detected = []
        for technology, patterns in technologies.items():
            for pattern in patterns:
                if re.search(pattern, source, re.IGNORECASE):
                    detected.append(technology)
                    break
        findings[category] = detected
    return findings

def detect_headers(headers):
    results = {}
    server = headers.get("Server")
    powered = headers.get("X-Powered-By")
    if server:
        results["Web Server"] = server
    if powered:
        results["Backend Information"] = powered
    if headers.get("CF-Ray") or "cloudflare" in headers.get("Server", "").lower():
        results["CDN / Proxy"] = "Cloudflare"
    elif "x-amz-cf-id" in {key.lower() for key in headers}:
        results["CDN / Proxy"] = "Amazon CloudFront"
    elif "x-vercel-id" in {key.lower() for key in headers}:
        results["Hosting / Platform"] = "Vercel"
    return results

def detect_backend(headers, cookies, source=""):
    results = []
    powered = headers.get("X-Powered-By", "").lower()
    server = headers.get("Server", "").lower()
    cookie_names = " ".join(cookies.keys()).lower()
    source_lower = source.lower()
    if "express" in powered:
        results.append("Node.js / Express")
    if "php" in powered or "phpsessid" in cookie_names:
        results.append("PHP")
    if "csrftoken" in cookie_names:
        results.append("Django (Possible)")
    if "django" in powered:
        results.append("Django")
    if "flask" in powered:
        results.append("Flask")
    if "laravel_session" in cookie_names:
        results.append("Laravel")
    if "asp.net" in powered:
        results.append("ASP.NET")
    if "asp.net_sessionid" in cookie_names:
        results.append("ASP.NET")
    if "jsessionid" in cookie_names:
        results.append("Java / JSP")
    if "gunicorn" in server:
        results.append("Gunicorn (Python WSGI Server)")
    if "uvicorn" in server:
        results.append("Uvicorn (ASGI Server)")
    return list(dict.fromkeys(results))

def analyze_website(url):
    try:
        print("\n[*] Connecting to website...")
        response = requests.get(
            url,
            headers=HEADERS,
            timeout=10,
            allow_redirects=True
        )
        print(f"[+] Status Code: {response.status_code}")
        print(f"[+] Final URL: {response.url}")
        if "html" not in response.headers.get("Content-Type", "").lower():
            print("[-] Response is not HTML.")
            return
        source = response.text[:2_000_000]
        print("\n[*] Analyzing website technologies...")
        findings = detect_signatures(source)
        for category, technologies in findings.items():
            print(f"\n[+] {category}:")
            if technologies:
                for tech in technologies:
                    print(f"    [FOUND] {tech}")
            else:
                print("    No evidence found.")
        print("\n[+] Server Information:")
        header_info = detect_headers(response.headers)
        if header_info:
            for key, value in header_info.items():
                print(f"    {key}: {value}")
        else:
            print("    No information found.")
        backend = detect_backend(
            response.headers,
            response.cookies,
            source,
        )
        print("\n[+] Backend Technologies:")
        if backend:
            for tech in backend:
                print(f"    [FOUND] {tech}")
        else:
            print("    No evidence found.")
        generator = re.findall(
            r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)',
            source,
            re.IGNORECASE
        )
        print("\n[+] Generator Information:")
        if generator:
            for item in generator:
                print(f"    {item}")
        else:
            print("    No generator information found.")
        title = re.search(
            r"<title[^>]*>(.*?)</title>",
            source,
            re.IGNORECASE | re.DOTALL
        )
        print("\n[+] Website Information:")
        if title:
            print(f"    Title: {title.group(1).strip()}")
        print(f"    Content Length: {len(response.content)} bytes")
        print(f"    Content Type: {response.headers.get('Content-Type', 'Unknown')}")
        print(f"    Scan Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("\n" + "=" * 60)
        print("[+] Technology Detection Completed")
        print("=" * 60)
    except requests.exceptions.Timeout:
        print("[-] Connection timed out.")
    except requests.exceptions.ConnectionError:
        print("[-] Could not connect to website.")
    except requests.exceptions.RequestException as error:
        print(f"[-] Request Error: {error}")
    except Exception as error:
        print(f"[-] Unexpected Error: {error}")

def main():
    banner()
    target = input("\n[?] Enter website URL: ")
    try:
        url = normalize_url(target)
        print(f"\n[+] Target: {url}")
        analyze_website(url)
    except ValueError as error:
        print(f"[-] {error}")