### What is It:
**Information gathering** is the first stage in the penetration testing process. It is focused on: 
- Identifying assets
- Discovering hidden information
- Analyzing the attack surface
- Gathering intelligence on a target

There are two types of information gathering or reconnaissance:

1. **Active Reconnaissance** - information gathering that interacts directly with the target
2. **Passive Reconnaissance** - information gathering that interacts indirectly with the target

Types of Active Reconnaissance include:
1. **Port Scanning** - identifying open ports and services running on a target (Tools: Nmap, Masscan)
2. **Vulnerability Scanning** - probing a target for known vulnerability signatures (Tools: Nessus, OpenVAS)
3. **Network Mapping** - Mapping a target network's topology including connected devices and their relationships (Tools: Traceroute, Nmap)
4. **Banner Grabbing** - Retrieving information from banners displayed by services running on the target (Tools: Netcat, curl)
5. **OS Fingerprinting** - Identifying the operating system running on the target (Tools: Nmap, Xprobe2)
6. **Service Enumeration** - Determining the specific versions of services running on open ports (Tools: Nmap)
7. **Web Spidering** - Crawling a target website to identify web pages, directories, and files (Tools: Burp Suite Spider, ZAP Spider, Scrapy)

Types of Passive Reconnaissance include:
1. **Search Engine Queries** - Utilizing search engines to uncover information about the target including web assets, social media profiles, and news articles (Tools: Google, Bing, DuckDuckGo, Brave)
2. **WHOIS Lookups** - Querying WHOIS databases to retrieve domain registration details (Tools: whois)
3. **DNS** - Analyzing DNS records to identify subdomains, mail servers, and other infrastructure (Tools: Dig, nslookup, dnsenum, dnsrecon)
4. **Web Archive Analysis** - Examining historical snapshots of a target's assets to identify changes, vulnerabilities, or hidden information (Tools: Wayback Machine)
5. **Social Media Analysis** - Gathering information from social media platforms (Tools: LinkedIn, Twitter, Facebook, Instagram, etc.)
6. **Code Repositories** - Analyzing publicly accessible code repositories for exposed credentials or vulnerabilities (Tools: Github, Gitlab)
### How to Do It
Start with Passive Recon and move into Active:
1. Check domain ownership, web searches, and DNS analysis
2. Fingerprint and map the application's open ports with nmap
3. Analyze the site for source code and links
4. Check well-known directories and files like robots.txt, sitemap.xml, /.well-known/security.txt, /.well-known/change-password, openid-configuration, assetlinks.json, mta-sts.txt
5. Check for banners and WAFs
#### Commands:
Any text in () is optional

| Command                     | Description                                                                                                                                                          |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| WHOIS                       | whois DOMAIN                                                                                                                                                         |
| DNS Querying                | dig (-x for reverse) (@NS-IP) (RECORDTYPE) DOMAIN                                                                                                                    |
| DNS Subdomain Bruteforcing  | dnsenum --enum DOMAIN -f WORDLIST                                                                                                                                    |
| DNS Zone Transfer (Rare)    | dig axfr DOMAIN @NS-IP                                                                                                                                               |
| Vhost Bruteforcing          | gobuster vhost -u http(:)//DOMAIN/ -w WORDLIST --append-domain -t 50                                                                                                 |
| Website Fingerprinting      | whatweb -v DOMAIN                                                                                                                                                    |
| Banner Grabbing             | curl -I DOMAIN                                                                                                                                                       |
| Service + OS Fingerprinting | nmap -p- -A IP                                                                                                                                                       |
| WAF Detection               | wafw00f DOMAIN                                                                                                                                                       |
| Passive Recon Automation    | bbot -t DOMAIN -f subdomain-enum email-enum cloud-Enum -rf passive loud slow --strict-scope -n target_web_passive                                                    |
| Active Recon Automation     | bbot -t DOMAIN -f subdomain-enum web -rf loud slow -c web.spider_distance=2 web.spider_depth=3 web.spider_links_per_page=25 --strict-scope -n target_web_active_safe |
| Directory Fuzzing           | ffuf -w WORDLIST -u http(:)//IP:PORT/FUZZ (-recursion -recursion-depth 2)                                                                                            |
| File Fuzzing                | ffuf -w WORDLIST -u http(:)//IP:PORT/FUZZ -e .php,.html,.txt,.bak,.js                                                                                                |

Wordlist Choices from SecLists (Installed by Default on Kali):

| Purpose                    | SecLists Location                                                     |
| -------------------------- | --------------------------------------------------------------------- |
| DNS Subdomain Bruteforcing | /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt   |
| Vhost Bruteforcing         | /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt   |
| Directory Bruteforcing     | /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt |
| File Fuzzing               | /usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt       |
