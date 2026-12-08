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
    print("=" * 55)
    print("              PySecToolkit DNS Lookup")
    print("=" * 55)

def dns_query(domain, record_type):
    try:
        answers = dns.resolver.resolve(domain, record_type)
        print(f"\n[+] {record_type} Records:")
        for answer in answers:
            print(f"    {answer}")
    except dns.resolver.NoAnswer:
        print(f"[-] No {record_type} records found.")
    except dns.resolver.NXDOMAIN:
        print("[-] Domain does not exist.")
    except dns.resolver.Timeout:
        print("[-] DNS request timed out.")
    except Exception as error:
        print(f"[-] Error: {error}")

def reverse_lookup(ip):
    try:
        reversed_ip = dns.reversename.from_address(ip)
        result = dns.resolver.resolve(reversed_ip, "PTR")
        print("\n[+] Reverse DNS Results:")
        for answer in result:
            print(f"    {answer}")
    except Exception as error:
        print(f"[-] Reverse lookup failed: {error}")

def get_domain_ip(domain):
    try:
        results = socket.getaddrinfo(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        ips = sorted(set(item[4][0] for item in results))
        print("\n[+] Resolved IP Addresses:")
        for ip in ips:
            print(f"    {ip}")
    except socket.gaierror:
        print("[-] Could not resolve domain.")

def full_lookup(domain):
    records = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    print("\n[*] Starting Full DNS Lookup...")
    for record in records:
        dns_query(domain, record)

def menu():
    print("\n")
    print("[1] Full DNS Lookup")
    print("[2] Reverse DNS Lookup")
    print("[3] Resolve IP Addresses")
    print("[0] Exit")

def main():
    banner()
    while 1:
        menu()
        choice = input("\n[?] Select option: ").strip()
        if choice == "0":
            print("\n[+] Exiting DNS Lookup...")
            break
        elif choice == "1":
            domain = input("[?] Enter domain: ").strip()
            full_lookup(domain)
            if not domain:
                print("[-] Domain cannot be empty.")
                continue
        elif choice == "2":
            ip = input("[?] Enter IP address: ").strip()
            reverse_lookup(ip)
        elif choice == "3":
            domain = input("[?] Enter domain: ").strip()
            get_domain_ip(domain)
        else:
            print("[-] Invalid option.")