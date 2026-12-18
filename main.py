#!/usr/bin/python
'''Created by Bl4ck-H4ck3r'''

import sys
from cli import app
try:
    import socket, requests, dns.resolver, dns.reversename, ssl
    from urllib.parse import urlparse
    from colorama import init
    from bs4 import BeautifulSoup
    from collections import defaultdict
except:
    print('[!] installing libraries.')
    os.system('pip install -r requirements.txt')
    print('libraries were installed successfully.')
    

BLUE = '\033[34m'
GREEN = '\033[92m'
RED = '\033[31m'
YELLOW = "\033[33m"
LINK = "\033[94m"
RESET = "\033[0;0m"

init()

if __name__ == "__main__":
    try:
        app.main()
    except KeyboardInterrupt as e:
        print(RED+str(e))
        sys.exit()