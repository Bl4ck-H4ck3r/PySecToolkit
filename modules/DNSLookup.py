import dns.resolver
import dns.reversename
import socket
from datetime import datetime
from colorama import init


BLUE = '\033[34m'
GREEN = '\033[92m'
RED = '\033[31m'
YELLOW = "\033[33m"
LINK = "\033[94m"
RESET = "\033[0;0m"

init()

def banner():
    print()
    print(BLUE+"=" * 55+RESET)
    print(RED+"              PySecToolkit DNS Lookup"+RESET)
    print(BLUE+"=" * 55+RESET)

def dns_query(domain, record_type):
    try:
        answers = dns.resolver.resolve(domain, record_type)
        print(GREEN+f"\n[+] {record_type} Records:"+RESET)
        for answer in answers:
            print(GREEN+f"    {answer}"+RESET)
            print()
    except dns.resolver.NoAnswer:
        print(RED+f"[-] No {record_type} records found."+RESET)
    except dns.resolver.NXDOMAIN:
        print(RED+"[-] Domain does not exist."+RESET)
    except dns.resolver.Timeout:
        print(RED+"[-] DNS request timed out."+RESET)
    except Exception as error:
        print(RED+f"[-] Error: {error}")

def reverse_lookup(ip):
    try:
        reversed_ip = dns.reversename.from_address(ip)
        result = dns.resolver.resolve(reversed_ip, "PTR")
        print(GREEN+"\n[+] Reverse DNS Results:"+RESET)
        for answer in result:
            print(GREEN+f"    {answer}"+RESET)
    except Exception as error:
        print(RED+f"[-] Reverse lookup failed: {error}"+RESET)

def get_domain_ip(domain):
    try:
        results = socket.getaddrinfo(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        ips = sorted(set(item[4][0] for item in results))
        print(GREEN+"\n[+] Resolved IP Addresses:"+RESET)
        for ip in ips:
            print(GREEN+f"    {ip}"+RESET)
    except socket.gaierror:
        print(RED+"[-] Could not resolve domain."+RESET)

def full_lookup(domain):
    records = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    print(LINK+"\n[*] Starting Full DNS Lookup..."+RESET)
    for record in records:
        dns_query(domain, record)

def menu():
    print()
    print(YELLOW)
    print("[1] Full DNS Lookup")
    print("[2] Reverse DNS Lookup")
    print("[3] Resolve IP Addresses")
    print("[0] Exit")
    print(RESET)

def main():
    banner()
    while 1:
        menu()
        choice = input("\n[?] Select option: ").strip()
        print()
        if choice == "0":
            print(GREEN+"\n[+] Exiting DNS Lookup..."+RESET)
            break
        elif choice == "1":
            domain = input("[?] Enter domain: ").strip()
            full_lookup(domain)
            if not domain:
                print(RED+"[-] Domain cannot be empty."+RESET)
                continue
        elif choice == "2":
            ip = input("[?] Enter IP address: ").strip()
            reverse_lookup(ip)
        elif choice == "3":
            domain = input("[?] Enter domain: ").strip()
            get_domain_ip(domain)
        else:
            print(RED+"[-] Invalid option."+RESET)