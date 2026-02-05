import re
import urllib.parse
import tldextract
import datetime
import numpy as np
from email.parser import Parser
from urllib.parse import urlparse
from difflib import SequenceMatcher
import warnings
warnings.filterwarnings('ignore')

class AdvancedURLAnalyzer:
    """Advanced URL analysis for phishing detection"""
    
    def __init__(self, url: str):
        self.url = url.strip()
        self.parsed = urllib.parse.urlparse(self.url)
        self.extracted = tldextract.extract(self.url)
        self.findings = []
        self.score = 0
        self.details = {}
        self.risk_factors = []
        
    def calculate_entropy(self, text):
        """Calculate Shannon entropy for string"""
        if not text:
            return 0
        entropy = 0
        for x in range(256):
            p_x = float(text.count(chr(x))) / len(text)
            if p_x > 0:
                entropy += - p_x * np.log2(p_x)
        return entropy
    
    def analyze_advanced(self):
        from utils import CONFIG  
        
        self.details['scheme'] = self.parsed.scheme
        self.details['domain'] = self.parsed.netloc
        self.details['path'] = self.parsed.path
        self.details['query'] = self.parsed.query
        
        # Length Analysis
        url_length = len(self.url)
        self.details['length'] = url_length
        if url_length > 100:
            self.findings.append(f"⚠️ Excessive URL length ({url_length} characters)")
            self.score += 2
            self.risk_factors.append("long_url")
        
       
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        if re.search(ip_pattern, self.parsed.netloc):
            self.findings.append("🚨 IP address used instead of domain name")
            self.score += 4
            self.risk_factors.append("ip_address")
        
        # HTTPS Check
        if self.parsed.scheme != 'https':
            self.findings.append("⚠️ No HTTPS (insecure connection)")
            self.score += 2
            self.risk_factors.append("no_https")
        else:
            self.findings.append("✓ HTTPS connection secured")
        
        # Suspicious TLD
        tld = f".{self.extracted.suffix}"
        self.details['tld'] = tld
        if tld in CONFIG["SUSPICIOUS_TLDS"]:
            self.findings.append(f"⚠️ Suspicious TLD detected: {tld}")
            self.score += 3
            self.risk_factors.append("suspicious_tld")
        
        # Subdomain Analysis
        subdomain_count = len(self.extracted.subdomain.split('.')) if self.extracted.subdomain else 0
        self.details['subdomain_count'] = subdomain_count
        if subdomain_count > 3:
            self.findings.append(f"⚠️ Excessive subdomains ({subdomain_count})")
            self.score += 2
            self.risk_factors.append("many_subdomains")
        
        # Brand Impersonation
        domain_lower = self.extracted.domain.lower()
        for brand in CONFIG["BRANDS"]:
            similarity = SequenceMatcher(None, domain_lower, brand).ratio()
            if similarity > 0.7 and domain_lower != brand:
                self.findings.append(f"🚨 Possible brand impersonation: {brand}")
                self.score += 4
                self.risk_factors.append("brand_impersonation")
        
        # Phishing Keywords
        url_lower = self.url.lower()
        found_keywords = []
        for keyword in CONFIG["PHISHING_KEYWORDS"]:
            if keyword in url_lower:
                found_keywords.append(keyword)
        if found_keywords:
            self.findings.append(f"⚠️ Suspicious keywords: {', '.join(found_keywords)}")
            self.score += len(found_keywords) * 0.5
            self.risk_factors.append("suspicious_keywords")
        
        # URL Shortening
        for shortener in CONFIG["SHORTENERS"]:
            if shortener in self.url:
                self.findings.append(f"⚠️ URL shortening service detected: {shortener}")
                self.score += 1
                self.risk_factors.append("url_shortener")
        
        # @ Symbol Check
        if '@' in self.url:
            self.findings.append("🚨 @ symbol in URL (possible credentials)")
            self.score += 3
            self.risk_factors.append("credentials_in_url")
        
        # Entropy Analysis
        domain_entropy = self.calculate_entropy(self.extracted.domain)
        self.details['entropy'] = domain_entropy
        if domain_entropy > 4.0:
            self.findings.append(f"⚠️ High entropy domain (possible DGA)")
            self.score += 2
            self.risk_factors.append("high_entropy")
        
        # Typosquatting Detection
        if self.detect_typosquatting():
            self.score += 3
        
        # Homograph Attack Detection
        if self.detect_homograph():
            self.findings.append("🚨 Possible homograph attack (Punycode/Unicode)")
            self.score += 4
            self.risk_factors.append("homograph_attack")
        
        # Port Number Check
        if ':' in self.parsed.netloc:
            port = self.parsed.netloc.split(':')[-1]
            if port not in ['80', '443', '8080']:
                self.findings.append(f"⚠️ Unusual port number: {port}")
                self.score += 1
                self.risk_factors.append("unusual_port")
        
        # Check for encoded characters
        encoded_pattern = r'%[0-9a-fA-F]{2}'
        if re.search(encoded_pattern, self.url):
            self.findings.append("⚠️ URL contains encoded characters")
            self.score += 1
        
        return self.score, self.findings, self.details, self.risk_factors
    
    def detect_typosquatting(self):
        """Detect common typosquatting techniques"""
        domain = self.extracted.domain.lower()
        
        typos = {
            'google': ['go0gle', 'g00gle', 'googel', 'goog1e', 'gogle'],
            'paypal': ['paypai', 'paypa1', 'paypai', 'paypa1', 'paypai'],
            'microsoft': ['micros0ft', 'mircosoft', 'microsfot', 'micorsoft'],
            'amazon': ['amaz0n', 'amaz0n', 'amazonn', 'amaz0n', 'amzazon'],
            'facebook': ['faceb00k', 'facebok', 'facebookk', 'faceboook']
        }
        
        for brand, variations in typos.items():
            for variation in variations:
                if variation in domain or SequenceMatcher(None, domain, brand).ratio() > 0.85 and domain != brand:
                    self.findings.append(f"🚨 Typosquatting detected: {brand} -> {domain}")
                    self.risk_factors.append("typosquatting")
                    return True
        return False
    
    def detect_homograph(self):
        """Detect homograph attacks using Punycode"""
        try:
            if self.parsed.netloc.startswith('xn--'):
                return True
            
            for char in self.parsed.netloc:
                if ord(char) > 127:
                    return True
            
            return False
        except:
            return False
    
    def get_url_breakdown(self):
        """Detailed URL breakdown"""
        risk_color = "#4CAF50" if self.score < 3 else "#FF9800" if self.score < 8 else "#F44336"
        
        breakdown = f"""
╔═══════════════════════════════════════════════╗
║              URL ANALYSIS BREAKDOWN            ║
╠═══════════════════════════════════════════════╣
║ • Full URL: {self.url[:80]:<80} 
║   {'...' if len(self.url) > 80 else '':<80}
║ • Scheme: {self.parsed.scheme:<10} 
║ • Domain: {self.parsed.netloc:<30}
║ • Path: {self.parsed.path[:40]:<40}
║ • TLD: .{self.extracted.suffix:<10}
║ • Subdomains: {self.details.get('subdomain_count', 0):<3}
║ • Length: {len(self.url):<4} characters
║ • Entropy: {self.details.get('entropy', 0):.2f}
║ • Threat Score: {self.score:.1f}/15
║ • Risk Level: {'🟢 Low' if self.score < 3 else '🟡 Medium' if self.score < 8 else '🔴 High'}
╚═══════════════════════════════════════════════╝
        """
        return breakdown

class AdvancedHeaderAnalyzer:
    
    def __init__(self, raw_header: str):
        self.raw_header = raw_header.strip()
        self.header = Parser().parsestr(self.raw_header)
        self.findings = []
        self.score = 0
        self.details = {}
        self.risk_factors = []
        
    def analyze_advanced(self):
        """Comprehensive email header analysis"""
        from utils import CONFIG  # Import config
        
        # SPF Check
        spf = self.header.get("Received-SPF", "").lower()
        self.details['spf'] = spf
        if 'fail' in spf or 'softfail' in spf:
            self.findings.append("🚨 SPF validation FAILED")
            self.score += 3
            self.risk_factors.append("spf_fail")
        elif 'pass' in spf:
            self.findings.append("✓ SPF validation passed")
        else:
            self.findings.append("⚠️ SPF record not found")
            self.score += 1
        
        # DKIM Check
        dkim = self.header.get("DKIM-Signature", "")
        self.details['dkim'] = bool(dkim)
        if not dkim:
            self.findings.append("⚠️ DKIM signature missing")
            self.score += 2
            self.risk_factors.append("no_dkim")
        else:
            self.findings.append("✓ DKIM signature found")
        
        # DMARC Check
        dmarc = self.header.get("Authentication-Results", "").lower()
        self.details['dmarc'] = dmarc
        if 'dmarc=fail' in dmarc:
            self.findings.append("🚨 DMARC validation FAILED")
            self.score += 3
            self.risk_factors.append("dmarc_fail")
        elif 'dmarc=pass' in dmarc:
            self.findings.append("✓ DMARC validation passed")
        
        # Sender Analysis
        from_field = self.header.get("From", "")
        return_path = self.header.get("Return-Path", "")
        self.details['from'] = from_field
        self.details['return_path'] = return_path
        
        from_domain = self.extract_domain(from_field)
        return_domain = self.extract_domain(return_path)
        
        if from_domain and return_domain and from_domain != return_domain:
            self.findings.append(f"🚨 Domain mismatch: From={from_domain}, Return-Path={return_domain}")
            self.score += 3
            self.risk_factors.append("domain_mismatch")
        
        # Brand Impersonation in Sender
        from_lower = from_field.lower()
        for brand in CONFIG["BRANDS"]:
            if brand in from_lower:
                self.findings.append(f"⚠️ Brand mention in sender: {brand}")
                self.score += 2
                self.risk_factors.append("brand_in_sender")
        
        # Header Analysis
        received_headers = self.header.get_all("Received", [])
        self.details['received_count'] = len(received_headers)
        
        if len(received_headers) > 6:
            self.findings.append(f"⚠️ Unusual number of Received headers: {len(received_headers)}")
            self.score += 1
        
        # X-Headers
        x_headers = [k for k in self.header.keys() if k.startswith('X-')]
        if x_headers:
            self.findings.append(f"⚠️ Custom X-headers found: {', '.join(x_headers[:3])}")
            self.score += len(x_headers) * 0.3
        
        # Message-ID Analysis
        msg_id = self.header.get("Message-ID", "")
        if not msg_id:
            self.findings.append("⚠️ Missing Message-ID")
            self.score += 1
        
        # Date Analysis
        date_str = self.header.get("Date", "")
        try:
            if date_str:
                email_date = datetime.datetime.strptime(date_str, '%a, %d %b %Y %H:%M:%S %z')
                now = datetime.datetime.now(datetime.timezone.utc)
                time_diff = abs((now - email_date).total_seconds())
                
                if time_diff > 86400 * 7:
                    self.findings.append("⚠️ Unusual email date (possible forgery)")
                    self.score += 1
        except:
            self.findings.append("⚠️ Invalid or missing Date header")
            self.score += 1
        
        # Priority Headers
        priority = self.header.get("X-Priority", "") or self.header.get("Priority", "")
        if priority in ['1', 'High', 'Urgent']:
            self.findings.append("⚠️ High priority flag set (common in phishing)")
            self.score += 1
            self.risk_factors.append("high_priority")
        
        return self.score, self.findings, self.details, self.risk_factors
    
    def extract_domain(self, email_string):
        """Extract domain from email header string"""
        match = re.search(r'@([\w\.-]+)', email_string)
        return match.group(1) if match else None
    
    def get_header_timeline(self):
        """Create header timeline analysis"""
        received = self.header.get_all("Received", [])
        timeline = "📧 Email Header Analysis\n"
        timeline += "═" * 45 + "\n"
        
        if received:
            for i, rec in enumerate(reversed(received[-3:]), 1):
                timeline += f"Hop {i}: {rec[:80]}{'...' if len(rec) > 80 else ''}\n"
            if len(received) > 3:
                timeline += f"... and {len(received) - 3} more hops\n"
        else:
            timeline += "No Received headers found\n"
        
        timeline += "═" * 45 + "\n"
        timeline += f"Total hops: {len(received)} | Score: {self.score:.1f}"
        
        return timeline

class ContentAnalyzer:
    """Email content analysis for phishing indicators"""
    
    def __init__(self, body: str, subject: str = ""):
        self.body = body.lower()
        self.subject = subject.lower()
        self.findings = []
        self.score = 0
        
    def analyze(self):
        """Analyze email content for phishing indicators"""
        from utils import CONFIG  # Import config
        
        # Combined text for analysis
        combined = f"{self.subject} {self.body}"
        
        # Urgency Detection
        urgency_words = ["urgent", "immediate", "asap", "now", "right away", "attention", "important"]
        urgency_found = [w for w in urgency_words if w in combined]
        if urgency_found:
            self.findings.append(f"⚠️ Urgency language: {', '.join(set(urgency_found))}")
            self.score += 2
        
        # Fear Language
        fear_words = ["suspended", "locked", "terminated", "compromised", "hacked", 
                     "blocked", "closed", "expired", "penalty", "fine", "security", "alert"]
        fear_found = [w for w in fear_words if w in combined]
        if fear_found:
            self.findings.append(f"⚠️ Fear language: {', '.join(set(fear_found))}")
            self.score += 2
        
        # Grammatical Errors
        common_errors = ["dear costumer", "dear user", "kindly", "revert back", 
                        "verify you account", "click on below link", "urgent action required"]
        for error in common_errors:
            if error in combined:
                self.findings.append(f"⚠️ Common phishing grammar: '{error}'")
                self.score += 1
        
        # Request for Personal Info
        personal_info = ["password", "ssn", "social security", "credit card", "bank account",
                        "date of birth", "phone number", "address", "username", "login"]
        info_found = [w for w in personal_info if w in combined]
        if info_found:
            self.findings.append(f"🚨 Request for personal info: {', '.join(set(info_found))}")
            self.score += 3
        
        # Click Phrases
        click_phrases = ["click here", "click below", "click this link", "follow this link", 
                        "click the link", "click to verify"]
        for phrase in click_phrases:
            if phrase in combined:
                self.findings.append(f"⚠️ Generic link text: '{phrase}'")
                self.score += 1
                break
        
        return self.score, self.findings