#!/usr/bin/python
'''Created by Bl4ck-H4ck3r'''

import time
from datetime import datetime
import socket
from colorama import init


BLUE = '\033[34m'
GREEN = '\033[92m'
RED = '\033[31m'
YELLOW = "\033[33m"
LINK = "\033[94m"
RESET = "\033[0;0m"

init()

COMMON_PORTS = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRESQL",
    5900: "VNC",
    6379: "REDIS",
    8080: "HTTP-PROXY",
    8443: "HTTPS-ALT",
    27017: "MONGODB"
}

def banner():
    print("=" * 55)
    print("             PySecToolkit - Port Scanner")
    print("=" * 55)

def get_target():
    target = input("[?] Enter target IP or hostname: ").strip()
    try:
        ip = socket.gethostbyname(target)
        print(f"[+] Target resolved: {ip}")
        return target, ip

    except socket.gaierror:
        print("[-] Invalid hostname or IP.")
        return None, None

def scan_port(ip, port, timeout):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        if result == 0:
            service = COMMON_PORTS.get(port, "Unknown")
            return True, service
        return False, None
    except socket.error:
        return False, None

def scan_ports(ip, ports, timeout):
    open_ports = []
    print("\n")
    print("[+] Starting scan...")
    print("-" * 55)
    start_time = time.time()
    for port in ports:
        is_open, service = scan_port(ip, port, timeout)
        if is_open:
            print(f"[OPEN] Port {port:<6} | Service: {service}")
            open_ports.append((port, service))
    elapsed = time.time() - start_time
    print("-" * 55)
    print(f"[+] Scan completed in {elapsed:.2f} seconds")
    print(f"[+] Open ports found: {len(open_ports)}")
    return open_ports

def menu():
    print("\n")
    print("[1] Common Ports")
    print("[2] Single Port")
    print("[3] Port Range")
    print("[4] All TCP Ports (1-65535)")
    print("[0] Exit")

def get_ports():
    if choice == "0":
        print("\n[+] Exiting Port Scanner...")
    elif choice == "1":
        return list(COMMON_PORTS.keys())
    elif choice == "2":
        try:
            port = int(input("[?] Enter port: "))
            if 1 <= port <= 65535:
                return [port]
        except ValueError:
            pass
    elif choice == "3":
        try:
            start = int(input("[?] Start port: "))
            end = int(input("[?] End port: "))
            if 1 <= start <= end <= 65535:
                return list(range(start, end + 1))
        except ValueError:
            pass
    elif choice == "4":
        return list(range(1, 65536))
    print("[-] Invalid selection.")
    return None

def main():
    banner()
    while 1:
        menu()
        choice = input("\n[?] Select scan type: ").strip()
        target, ip = get_target()
        if not target:
            return
        ports = get_ports()
        if not ports:
            return
        try:
            timeout = float(input("[?] Timeout (default 0.5): ") or "0.5")
            if not 0.05 <= timeout <= 10:
                print("[-] Timeout must be between 0.05 and 10 seconds.")
                return
        except ValueError:
            print("[-] Invalid timeout.")
            return
        print("\n")
        print(f"[*] Target: {target} ({ip})")
        print(f"[*] Ports to scan: {len(ports)}")
        print(f"[*] Started at: {datetime.now()}")
        results = scan_ports(ip, ports, timeout)
        print("\n")
        print("========== SCAN REPORT ==========")
        if results:
            for port, service in results:
                print(f"{port}/TCP  OPEN  {service}")
        else:
            print("No open ports found.")
        print("=================================")