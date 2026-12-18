import requests
import uuid
from bs4 import BeautifulSoup
from colorama import init
from urllib.parse import (
    urlparse,
    urljoin,
    parse_qsl,
    urlencode,
    urlunparse
)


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

TIMEOUT = 10
MAX_TESTS = 30

HEADERS = {
    "User-Agent": "PySecToolkit-XSS-Scanner/1.0"
}

FINDINGS = []
TESTED = set()

def banner():
    print()
    print(BLUE+"=" * 55)
    print(RED+"          PySecToolkit - XSS Scanner")
    print(BLUE+"=" * 55)
    print(RESET)

def normalize_url(url):
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    if not parsed.netloc:
        raise ValueError("Invalid URL")
    return url

def detect_context(html, marker):
    position = html.find(marker)
    if position == -1:
        return "Not Reflected"
    before = html[:position]
    last_script_open = before.lower().rfind("<script")
    last_script_close = before.lower().rfind("</script>")
    if last_script_open > last_script_close:
        return "JavaScript Context"
    last_style_open = before.lower().rfind("<style")
    last_style_close = before.lower().rfind("</style>")
    if last_style_open > last_style_close:
        return "CSS Context"
    last_open = before.rfind("<")
    last_close = before.rfind(">")
    if last_open > last_close:
        return "HTML Attribute Context"
    return "HTML Text Context"

def analyze_reflection(response, marker):
    if marker not in response.text:
        return None
    context = detect_context(response.text, marker)
    return {
        "reflected": True,
        "context": context,
        "status": response.status_code
    }

def send_request(url, params):
    try:
        response = requests.get(
            url,
            params=params,
            headers=HEADERS,
            timeout=TIMEOUT,
            allow_redirects=True
        )
        return response
    except requests.RequestException as error:
        print(RED+f"[ERROR] Request failed: {error}"+RESET)
        return None

def add_finding(url, parameter, context, status):
    finding = {
        "url": url,
        "parameter": parameter,
        "context": context,
        "status": status
    }
    FINDINGS.append(finding)

def test_parameter(url, parameter, original_params):
    marker = "XSSCANARY" + uuid.uuid4().hex[:12]
    test_params = original_params.copy()
    test_params[parameter] = marker
    print(LINK+f"\n[*] Testing parameter: {parameter}"+RESET)
    response = send_request(url, test_params)
    if response is None:
        return
    result = analyze_reflection(response, marker)
    if result:
        print(YELLOW)
        print("[!] Input reflection detected")
        print(f"    Context: {result['context']}")
        print(f"    HTTP Status: {result['status']}")
        print(RESET)
        add_finding(
            url,
            parameter,
            result["context"],
            result["status"]
        )
    else:
        print(RED+"[-] No reflection detected"+RESET)

def discover_url_parameters(target):
    parsed = urlparse(target)
    params = parse_qsl(
        parsed.query,
        keep_blank_values=True
    )
    if not params:
        return
    base_url = urlunparse((
        parsed.scheme,
        parsed.netloc,
        parsed.path,
        parsed.params,
        "",
        ""
    ))
    print("\n[*] URL Parameters Found:")
    for parameter, _ in params:
        print(f"    - {parameter}")
    for parameter, _ in params:
        if len(TESTED) >= MAX_TESTS:
            return
        test_key = (base_url, parameter)
        if test_key in TESTED:
            continue
        TESTED.add(test_key)
        original_params = dict(params)
        test_parameter(
            base_url,
            parameter,
            original_params
        )

def discover_get_forms(target):
    print(LINK+"\n[*] Discovering GET Forms..."+RESET)
    try:
        response = requests.get(
            target,
            headers=HEADERS,
            timeout=TIMEOUT
        )
        soup = BeautifulSoup(response.text, "html.parser")
    except requests.RequestException as error:
        print(RED+f"\n[ERROR] Form discovery failed: {error}"+RESET)
        return
    forms = soup.find_all("form")
    for index, form in enumerate(forms, start=1):
        method = form.get("method", "get").lower()
        if method != "get":
            continue
        action = urljoin(
            response.url,
            form.get("action") or response.url
        )
        inputs = {}
        for field in form.find_all(["input", "textarea"]):
            name = field.get("name")
            if not name:
                continue
            field_type = field.get("type", "text").lower()
            if field_type in (
                "submit", "button", "file",
                "password", "hidden"
            ):
                continue
            inputs[name] = field.get("value", "")
        if not inputs:
            continue
        print(GREEN)
        print(f"\n[+] GET Form #{index}")
        print(f"    Action: {action}")
        print(f"    Inputs: {list(inputs.keys())}")
        print(RESET)
        for parameter in inputs:
            if len(TESTED) >= MAX_TESTS:
                return
            test_key = (action, parameter)
            if test_key in TESTED:
                continue
            TESTED.add(test_key)
            test_parameter(
                action,
                parameter,
                inputs
            )

def final_report():
    print(GREEN)
    print("=" * 55)
    print("             XSS SCANNER REPORT")
    print("=" * 55)
    print(f"\nTotal Findings: {len(FINDINGS)}")
    print(RESET)
    if not FINDINGS:
        print(RED+"\n[+] No reflected inputs detected."+RESET)
        return
    for index, finding in enumerate(FINDINGS, start=1):
        context = finding["context"]
        if context in (
            "JavaScript Context",
            "HTML Attribute Context"
        ):
            risk = "HIGH REVIEW PRIORITY"

        elif context == "HTML Text Context":
            risk = "MEDIUM REVIEW PRIORITY"
        else:
            risk = "REVIEW REQUIRED"
        print(GREEN)
        print(f"\nFinding #{index}")
        print(f"URL       : {finding['url']}")
        print(f"Parameter : {finding['parameter']}")
        print(f"Context   : {context}")
        print(f"HTTP      : {finding['status']}")
        print(f"Priority  : {risk}")
        print(RESET)
    print(RED)
    print("\n" + "=" * 55)
    print("Reflection findings are not confirmed XSS.")
    print("=" * 55)
    print(RESET)

def main():
    banner()
    while 1:
        target = input("\n[?] Enter Target URL (enter to exit): ").strip()
        try:
            target = normalize_url(target)
        except ValueError as error:
            print(f"[ERROR] {error}")
            return
        print(LINK+"\n[*] Starting XSS Scan...")
        print("[*] Mode: Non-executing reflection analysis"+RESET)
        discover_url_parameters(target)
        if len(TESTED) < MAX_TESTS:
            discover_get_forms(target)
        final_report()