import os
import sys

from colorama import init

from modules import DNSLookup, PortScanner, TechDetector, WebSecAuditor, SQLIScanner, XssScanner, DDos, PasswordGenerator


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

def banner():
	print(
	GREEN+'''
		          .AMMMMMMMMMMA.          
		        .AV. :::.:.:.::MA.        
		       A' :..        : .:`A       
		      A'..              . `A.     
		     A' :.    :::::::::  : :`A    
		     M  .    :::.:.:.:::  . .M    
		     M  :   ::.:.....::.:   .M    ''' + WHITE + '''
		     V : :.::.:........:.:  :V    
		    A  A:    ..:...:...:.   A A   
		   .V  MA:.....:M.::.::. .:AM.M   
		  A'  .VMMMMMMMMM:.:AMMMMMMMV: A  
		 :M .  .`VMMMMMMV.:A `VMMMMV .:M: 
		  V.:.  ..`VMMMV.:AM..`VMV' .: V  ''' + RED + '''
		   V.  .:. .....:AMMA. . .:. .V   
		    VMM...: ...:.MMMM.: .: MMV    
		        `VM: . ..M.:M..:::M'      
		          `M::. .:.... .::M       
		           M:.  :. .... ..M       
		           V:  M:. M. :M .V'''+RED+'''      By Black Hacker '''+'''
		           `V.:M.. M. :M.V'''+LINK+''' https://github.com/Bl4ck-H4ck3r''')
	print()
	print(RED+"=" * 93)
	print(
'''   _______  ___  ___  ________  _______   ______  ___________  ______      ______    ___        
  |   __ "\|"  \/"  |/"       )/"     "| /" _  "\("     _   ")/    " \    /    " \  |"  |      
  (. |__) :)\   \  /(:   \___/(: ______)(: ( \___))__/  \\__/// ____  \  // ____  \ ||  |      
  |:  ____/  \\  \/  \___  \   \/    |   \/ \        \\_ /  /  /    ) :)/  /    ) :)|:  |      
  (|  /      /   /    __/  \\  // ___)_  //  \ _     |.  | (: (____/ //(: (____/ //  \  |___   
 /|__/ \    /   /    /" \   :)(:      "|(:   _) \    \:  |  \        /  \        /  ( \_|:  \  
(_______)  |___/    (_______/  \_______) \_______)    \__|   \"_____/    \"_____/    \_______) 
'''
		)
	print("=" * 93)
	print(CYAN + """ 
 =====================================================
||                                                   ||
||  [1] dns lookup            [7]  sql injection     ||
||                                                   ||
||  [2] port scanner          [8]  XSS               ||
||                                                   ||
||  [3] ddos                  [9]                    ||
||                                                   ||
||  [4] website technology    [10]                   ||
||                                                   ||
||  [5] website security      [11]                   ||
||                                                   ||
||  [6] Password Generator    [0]  Exit              ||
||                                                   ||
 ===================================================== """ + RESET)

def main():
	os.system('cls')
	while 1:
		banner()
		choice = input(YELLOW + "\n[$] Select option >>> " + RESET).strip()
		if choice == "1":
			DNSLookup.main()
		elif choice == "2":
			PortScanner.main()
		elif choice == "3":
			DDos.main()
		elif choice == "4":
			WebSecAuditor.main()
		elif choice == "5":
			TechDetector.main()
		elif choice == "6":
			PasswordGenerator.main()
		elif choice == "7":
			SQLIScanner.main()
		elif choice == "8":
			XssScanner.main()
		elif choice == "9":
			pass
		else:
			print(RED+"\n[-] Invalid option."+RESET)
			continue