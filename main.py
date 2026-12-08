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
    sys.exit()

if __name__ == '__main__':
	app.main()