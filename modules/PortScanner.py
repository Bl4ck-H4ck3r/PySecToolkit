import time
from datetime import datetime
import socket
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
    print(BLUE +"""
 ===================================================== 
||             PySecToolkit Port Scanner             ||
 =====================================================  """ + CYAN + """ 
 =====================================================
||                                                   ||
||                 [1] Common Ports                  ||
||                                                   ||
||                  [2] Single Port                  ||
||                                                   ||
||                  [3] Port Range                   ||
||                                                   ||
||            [4] All TCP Ports (1-65535)            ||
||                                                   ||
||                     [5] Back                      ||
||                                                   ||
||                     [0] Exit                      ||
||                                                   ||
 ===================================================== """ + RESET)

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
    print()
    print(LINK)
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
    print(LINK)
    print(f"[+] Scan completed in {elapsed:.2f} seconds")
    print(f"[+] Open ports found: {len(open_ports)}")
    print(RESET)
    return open_ports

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
            ports = list(COMMON_PORTS.keys())
        elif choice == "2":
            try:
                port = int(input(YELLOW+"[?] Enter port: "+RESET))
                if 1 <= port <= 65535:
                    ports = [port]
                else:
                    print(RED+"[-] port must be between 1 and 65535"+RESET)
                    continue
            except ValueError:
                pass
        elif choice == "3":
            try:
                start = int(input(YELLOW+"[?] Start port: "+RESET))
                end = int(input(YELLOW+"[?] End port: "+RESET))
                if not start or not end:
                    continue
                if 1 <= start <= end <= 65535:
                    ports = list(range(start, end + 1))
            except ValueError:
                pass
        elif choice == "4":
            ports = list(range(1, 65536))
        elif choice == "5":
            print(LRED+"\n[<-] Back to main menu"+RESET)
            break
        else:
            print(RED+"\n[-] Invalid option.\n"+RESET)
            continue
        target = input(YELLOW+"\n[?] Enter target IP or hostname: "+RESET).strip()
        if not target:
            print(RED+"\n[-] Domain cannot be empty."+RESET)
            continue
        try:
            ip = socket.gethostbyname(target)
        except socket.gaierror:
            print(RED+"\n[-] Invalid hostname or IP."+RESET)
            continue
        try:
            timeout = float(input(YELLOW+"[?] Timeout (default 0.5): "+RESET) or "0.5")
            if not 0.05 <= timeout <= 10:
                print(RED+"[-] Timeout must be between 0.05 and 10 seconds."+RESET)
        except ValueError:
            print(RED+"[-] Invalid timeout."+RESET)
        print()
        print(MAGNETA)
        print(f"[*] Target: {target} ({ip})")
        print(f"[*] Ports to scan: {len(ports)}")
        print(f"[*] Started at: {datetime.now()}")
        print(RESET)
        results = scan_ports(ip, ports, timeout)
        print()
        if results:
            print(GREEN)
            print("========== SCAN REPORT ==========")
            for port, service in results:
                print(f" {port}/TCP  OPEN  {service}")
            print("=================================")
        else:
            print(RED)
            print("========== SCAN REPORT ==========")
            print("No open ports found.")
            print("=================================")
        print(RESET)