import os
import sys

from colorama import init

from modules import DNSLookup, PortScanner, TechDetector, WebSecAuditor, SQLIScanner, XssScanner, DDos


BLUE = '\033[34m'
GREEN = '\033[92m'
RED = '\033[31m'
YELLOW = "\033[33m"
LINK = "\033[94m"
RESET = "\033[0;0m"

init()

def banner():
	print(
	RED+'''
	          .AMMMMMMMMMMA.          
	        .AV. :::.:.:.::MA.        
	       A' :..        : .:`A       
	      A'..              . `A.     
	     A' :.    :::::::::  : :`A    
	     M  .    :::.:.:.:::  . .M    
	     M  :   ::.:.....::.:   .M    
	     V : :.::.:........:.:  :V    
	    A  A:    ..:...:...:.   A A   
	   .V  MA:.....:M.::.::. .:AM.M   
	  A'  .VMMMMMMMMM:.:AMMMMMMMV: A  
	 :M .  .`VMMMMMMV.:A `VMMMMV .:M: 
	  V.:.  ..`VMMMV.:AM..`VMV' .: V  
	   V.  .:. .....:AMMA. . .:. .V   
	    VMM...: ...:.MMMM.: .: MMV    
	        `VM: . ..M.:M..:::M'      
	          `M::. .:.... .::M       
	           M:.  :. .... ..M       
	           V:  M:. M. :M .V'''+GREEN+''' By BlackHacker'''+RED+'''
	           `V.:M.. M. :M.V'''+LINK+''' https://github.com/Bl4ck-H4ck3r'''+RESET)

def menu():
	print("\n")
	print(YELLOW)
	print("[1] dns lookup")
	print("[2] port scanner")
	print("[3] website technology detector")
	print("[4] website security auditor")
	print("[5] sql injection scanner")
	print("[6] Xss scanner")
	print("[7] DDos Attack")
	print("[0] Exit")
	print(RESET)

def main():
	while 1:
		os.system('cls')
		banner()
		menu()
		choice = input("\n[?] Select option: ").strip()
		if choice == "0":
			print("\n[+] Exiting ...")
			sys.exit()
		elif choice == "1":
			DNSLookup.main()
		elif choice == "2":
			PortScanner.main()
		elif choice == "3":
			TechDetector.main()
		elif choice == "4":
			WebSecAuditor.main()
		elif choice == "5":
			SQLIScanner.main()
		elif choice == "6":
			XssScanner.main()
		elif choice == "7":
			DDos.main()