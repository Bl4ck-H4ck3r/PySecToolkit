import sys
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
MAGNETA = '\033[35m'
CYAN = '\033[36m'
WHITE = '\033[39m'
LRED = '\033[91m'
RESET = "\033[0;0m"

init()

def banner():
    print(BLUE +"""
 ===================================================== 
||             PySecToolkit DNS Lookup               ||
 =====================================================  """ + CYAN + """ 
 =====================================================
||                                                   ||
||               [1] Full DNS Lookup                 ||
||                                                   ||
||              [2] Reverse DNS Lookup               ||
||                                                   ||
||             [3] Resolve IP Addresses              ||
||                                                   ||
||                     [4] Back                      ||
||                                                   ||
||                     [0] Exit                      ||
||                                                   ||
 ===================================================== """ + RESET)

def dns_query(domain, record_type):
    try:
        answers = dns.resolver.resolve(domain, record_type)
        print(GREEN+f"\n[+] {record_type} Records:"+RESET)
        for answer in answers:
            print(GREEN+f"    {answer}"+RESET)
            print()
    except dns.resolver.NoAnswer:
        print(RED+f"\n[-] No {record_type} records found."+RESET)
    except dns.resolver.NXDOMAIN:
        print(RED+"\n[-] Domain does not exist."+RESET)
    except dns.resolver.Timeout:
        print(RED+"\n[-] DNS request timed out."+RESET)
    except Exception as error:
        print(RED+f"\n[-] Error: {error}")

def reverse_lookup(ip):
    try:
        reversed_ip = dns.reversename.from_address(ip)
        result = dns.resolver.resolve(reversed_ip, "PTR")
        print(GREEN+"\n[+] Reverse DNS Results:"+RESET)
        for answer in result:
            print(GREEN+f"    {answer}"+RESET)
    except Exception as error:
        print(RED+f"\n[-] Reverse lookup failed: {error}"+RESET)

def get_domain_ip(domain):
    try:
        results = socket.getaddrinfo(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        ips = sorted(set(item[4][0] for item in results))
        print(GREEN+"\n[+] Resolved IP Addresses:"+RESET)
        for ip in ips:
            print(GREEN+f"    {ip}"+RESET)
    except socket.gaierror:
        print(RED+"\n[-] Could not resolve domain."+RESET)

def full_lookup(domain):
    records = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    print(MAGNETA+"\n[*] Starting Full DNS Lookup..."+RESET)
    for record in records:
        dns_query(domain, record)

def main():
    while 1:
        banner()
        choice = input(YELLOW+"\n[$] Select option >>> "+RESET).strip()
        if not choice:
            print(RED+"[-] Invalid selection.")
            continue
        elif choice == '0':
            print(LRED+"\n[x] Exiting PySecToolkit..."+RESET)
            sys.exit()
        elif choice == "1":
            domain = input(YELLOW+"[?] Enter domain : "+RESET).strip()
            if not domain:
                print(RED+"[-] Domain cannot be empty."+RESET)
                continue
            print(MAGNETA)
            print(f"[*] Target: {domain}")
            print(f"[*] Started at: {datetime.now()}")
            print(RESET)
            full_lookup(domain)
        elif choice == "2":
            ip = input(YELLOW+"[?] Enter IP address : "+RESET).strip()
            if not ip:
                print(RED+"[-] IP cannot be empty."+RESET)
                continue
            print(MAGNETA)
            print(f"[*] Target: {ip}")
            print(f"[*] Started at: {datetime.now()}")
            print(RESET)
            reverse_lookup(ip)
        elif choice == "3":
            domain = input(YELLOW+"[?] Enter domain : "+RESET).strip()
            if not domain:
                print(RED+"\n[-] Domain cannot be empty."+RESET)
                continue
            print(MAGNETA)
            print(f"[*] Target: {domain}")
            print(f"[*] Started at: {datetime.now()}")
            print(RESET)
            get_domain_ip(domain)
        elif choice == "4":
            print(LRED+"\n[<-] Back to main menu"+RESET)
            break
        else:
            print(RED+"\n[-] Invalid option.\n"+RESET)
            continue