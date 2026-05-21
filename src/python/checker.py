import sys
import json
import ssl
import socket
from urllib.parse import urlparse
import requests
from bs4 import BeautifulSoup
import tldextract

class PhishingChecker:
    def __init__(self):
        self.session = requests.Session()
        self.session.max_redirects = 10
        # Set a timeout for all requests
        self.timeout = 10

    def check(self, initial_url):
        result = {
            "initial_url": initial_url,
            "final_url": None,
            "redirect_chain": [],
            "domain_info": {
                "full_domain": None,
                "root_domain": None,
                "is_homograph": False
            },
            "ssl_info": {
                "has_ssl": False,
                "is_valid": False,
                "issuer": None,
                "is_free_ca": False
            },
            "whois_info": {
                "domain_age_days": None
            },
            "reputation": {
                "provider": "Google Safe Browsing (Mock)",
                "is_flagged": False,
                "details": []
            },
            "search_index": {
                "provider": "DuckDuckGo",
                "is_indexed": False
            },
            "content_analysis": {
                "suspicious_keywords_found": 0,
                "has_login_form": False
            },
            "decision": {
                "status": "unknown",
                "reason": ""
            }
        }

        try:
            # 1. Redirect Tracing
            final_url, chain, html_content = self.trace_redirects(initial_url)
            result["final_url"] = final_url
            result["redirect_chain"] = chain

            # 2. URL Parsing & Homograph Detection
            parsed_url = urlparse(final_url)
            full_domain = parsed_url.hostname
            ext = tldextract.extract(full_domain)
            root_domain = f"{ext.domain}.{ext.suffix}"

            result["domain_info"]["full_domain"] = full_domain
            result["domain_info"]["root_domain"] = root_domain
            result["domain_info"]["is_homograph"] = self.check_homograph(full_domain)

            # 3. SSL/TLS Certificate Check
            if parsed_url.scheme == 'https':
                result["ssl_info"] = self.check_ssl(full_domain)

            # 4. Domain Age (WHOIS) Check - Mocked
            result["whois_info"]["domain_age_days"] = self.mock_whois(root_domain)

            # 5. Reputation Checking - Mocked
            result["reputation"]["is_flagged"] = self.mock_reputation_check(full_domain)

            # 6. Search Engine Verification
            result["search_index"]["is_indexed"] = self.check_search_index(full_domain)

            # 7. Page Content Analysis
            if html_content:
                result["content_analysis"] = self.analyze_content(html_content)

            # 8. Decision Engine
            self.make_decision(result)

        except Exception as e:
            result["decision"]["status"] = "error"
            result["decision"]["reason"] = f"Failed to process URL: {str(e)}"

        return result

    def trace_redirects(self, url):
        chain = []
        try:
            response = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            
            # Build the chain from history
            for resp in response.history:
                chain.append(resp.url)
            
            # Add the final URL
            chain.append(response.url)
            
            # If no redirects happened, history is empty, so we just have the initial URL
            if not response.history:
                chain = [url]
                if response.url != url:
                    chain.append(response.url)

            return response.url, chain, response.text
        except requests.RequestException as e:
            raise Exception(f"Tracing failed: {str(e)}")

    def check_homograph(self, domain):
        return 'xn--' in domain

    def check_ssl(self, hostname):
        ssl_info = {
            "has_ssl": False,
            "is_valid": False,
            "issuer": None,
            "is_free_ca": False
        }
        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, 443), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    ssl_info["has_ssl"] = True
                    ssl_info["is_valid"] = True # If wrap_socket succeeds with default context, it's valid
                    
                    # Extract issuer
                    issuer_dict = dict(x[0] for x in cert['issuer'])
                    issuer = issuer_dict.get('organizationName', 'Unknown')
                    ssl_info["issuer"] = issuer
                    
                    free_cas = ["Let's Encrypt", "ZeroSSL", "Cloudflare"]
                    ssl_info["is_free_ca"] = any(ca in issuer for ca in free_cas)
                    
        except Exception:
            # Could be invalid cert, timeout, etc.
            pass
            
        return ssl_info

    def mock_whois(self, domain):
        if 'suspicious' in domain:
            return 5
        return 365

    def mock_reputation_check(self, domain):
        bad_domains = ['malicious.com', 'phishing.net']
        return domain in bad_domains

    def check_search_index(self, domain):
        import os
        google_api_key = os.environ.get('GOOGLE_API_KEY')
        google_cx = os.environ.get('GOOGLE_CX')

        if google_api_key and google_cx:
            try:
                params = {
                    'key': google_api_key,
                    'cx': google_cx,
                    'q': f'site:{domain}'
                }
                response = self.session.get("https://www.googleapis.com/customsearch/v1", params=params, timeout=self.timeout)
                data = response.json()
                return 'items' in data and len(data['items']) > 0
            except Exception as e:
                print(f"Google Search API error, falling back to DuckDuckGo: {e}")
                # Fallback to DuckDuckGo

        try:
            headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}
            response = self.session.get(f"https://html.duckduckgo.com/html/?q=site:{domain}", headers=headers, timeout=self.timeout)
            soup = BeautifulSoup(response.text, 'html.parser')
            results = soup.find_all('a', class_='result__url')
            return len(results) > 0
        except Exception:
            return False

    def analyze_content(self, html):
        analysis = {
            "suspicious_keywords_found": 0,
            "has_login_form": False
        }
        if not html:
            return analysis

        soup = BeautifulSoup(html, 'html.parser')
        text = soup.get_text().lower()
        
        keywords = ['login', 'verify your account', 'password', 'update your billing', 'urgent']
        found_count = sum(1 for kw in keywords if kw in text)
        
        has_login_form = len(soup.find_all('input', type='password')) > 0

        analysis["suspicious_keywords_found"] = found_count
        analysis["has_login_form"] = has_login_form
        return analysis

    def make_decision(self, result):
        is_flagged = result["reputation"]["is_flagged"]
        is_homograph = result["domain_info"]["is_homograph"]
        has_login_form = result["content_analysis"]["has_login_form"]
        
        domain_age = result["whois_info"]["domain_age_days"]
        is_new_domain = domain_age is not None and domain_age < 30
        
        is_free_ssl = result["ssl_info"]["is_free_ca"]
        is_indexed = result["search_index"]["is_indexed"]
        has_suspicious_keywords = result["content_analysis"]["suspicious_keywords_found"] > 0

        if is_flagged or (is_homograph and has_login_form):
            result["decision"]["status"] = "malicious"
            result["decision"]["reason"] = "Domain is flagged by reputation engine or is a homograph attack with a login form."
        elif is_new_domain or (is_free_ssl and not is_indexed and has_suspicious_keywords):
            result["decision"]["status"] = "suspicious"
            result["decision"]["reason"] = "Domain exhibits suspicious characteristics (e.g., very new, or uses free SSL, is not indexed, and contains suspicious keywords)."
        else:
            result["decision"]["status"] = "safe"
            result["decision"]["reason"] = "Domain appears safe based on current heuristics."

if __name__ == "__main__":
    url_to_test = sys.argv[1] if len(sys.argv) > 1 else 'https://example.com'
    checker = PhishingChecker()
    result = checker.check(url_to_test)
    print(json.dumps(result, indent=2))