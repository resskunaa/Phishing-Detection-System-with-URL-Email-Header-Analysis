import datetime

CUSTOM_THEME = {
    "primary": "#2E7D32",      # Dark Green
    "secondary": "#4CAF50",    # Green
    "accent": "#8BC34A",       # Light Green
    "danger": "#F44336",       # Red
    "warning": "#FF9800",      # Orange
    "success": "#4CAF50",      # Green
    "background": "#1A1A1A",   # Dark background
    "surface": "#2D2D2D",      # Card background
    "text": "#FFFFFF",         # White text
    "text_secondary": "#B0B0B0" # Gray text
}

CONFIG = {
    "THRESHOLDS": {
        "HIGH_RISK": 8,
        "MEDIUM_RISK": 5,
        "LOW_RISK": 3
    },
    "BRANDS": ["paypal", "microsoft", "google", "apple", "amazon", "facebook", 
               "twitter", "linkedin", "netflix", "spotify", "bank", "chase", 
               "wellsfargo", "citibank", "hsbc", "barclays"],
    "SUSPICIOUS_TLDS": [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".icu", ".info", ".biz"],
    "PHISHING_KEYWORDS": ["verify", "secure", "account", "login", "signin", 
                         "update", "confirm", "validate", "billing", "payment", "password", "credential"],
    "SHORTENERS": ["bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", 
                   "buff.ly", "adf.ly", "shorte.st", "cutt.ly", "rb.gy"]
}

# ===================== SCORING ENGINE =====================

def calculate_risk_level(score):
    """Calculate risk level based on score"""
    if score >= CONFIG["THRESHOLDS"]["HIGH_RISK"]:
        return "🔴 HIGH RISK", "#F44336", 90
    elif score >= CONFIG["THRESHOLDS"]["MEDIUM_RISK"]:
        return "🟡 MEDIUM RISK", "#FF9800", 60
    elif score >= CONFIG["THRESHOLDS"]["LOW_RISK"]:
        return "🟢 LOW RISK", "#4CAF50", 30
    else:
        return "✅ SAFE", "#8BC34A", 10

def get_recommendation(risk_level, findings):
    """Get recommendations based on risk level"""
    recommendations = {
        "🔴 HIGH RISK": [
            "• DO NOT interact with this email/link",
            "• Report to security team immediately",
            "• Delete the email without clicking",
            "• Change passwords if already clicked",
            "• Scan system for malware"
        ],
        "🟡 MEDIUM RISK": [
            "• Exercise extreme caution",
            "• Verify sender through official channels",
            "• Do not enter any credentials",
            "• Check URL carefully before clicking"
        ],
        "🟢 LOW RISK": [
            "• Be cautious with unexpected emails",
            "• Verify sender authenticity",
            "• Check for HTTPS in links",
            "• Look for grammatical errors"
        ],
        "✅ SAFE": [
            "• Appears legitimate",
            "• Practice general security awareness",
            "• Report anything suspicious",
            "• Keep software updated"
        ]
    }
    
    return recommendations.get(risk_level, ["• No specific recommendations"])

# ===================== THREAT INTELLIGENCE =====================

class ThreatIntelligence:
    """Threat intelligence utilities"""
    
    @staticmethod
    def get_mitre_mappings(risk_factors):
        """Map findings to MITRE ATT&CK techniques"""
        mappings = {
            "brand_impersonation": "T1598 - Phishing for Information",
            "typosquatting": "T1583.001 - Acquire Infrastructure: Domains",
            "no_https": "T1566.002 - Phishing: Spearphishing Link",
            "spf_fail": "T1588.002 - Obtain Capabilities: Tool",
            "credentials_in_url": "T1539 - Steal Web Session Cookie",
            "homograph_attack": "T1583.001 - Acquire Infrastructure: Domains"
        }
        
        applicable = []
        for factor in risk_factors:
            if factor in mappings:
                applicable.append(mappings[factor])
        
        return list(set(applicable))

# ===================== REPORT GENERATION =====================

def generate_comprehensive_report(url_score, url_findings, url_details, url_risks,
                                 header_score, header_findings, header_details, header_risks,
                                 content_score, content_findings):
    """Generate comprehensive phishing analysis report"""
    
    total_score = url_score + header_score + content_score
    risk_level, color, _ = calculate_risk_level(total_score)
    
    report = f"""
╔═══════════════════════════════════════════════╗
║         PHISHING ANALYSIS REPORT              ║
╠═══════════════════════════════════════════════╣
║  Overall Risk Level: {risk_level:<20}   ║
║  Total Threat Score: {total_score:>5.1f}/15          ║
╠═══════════════════════════════════════════════╣
║                URL ANALYSIS                   ║
╠═══════════════════════════════════════════════╣
"""
    
    for finding in url_findings:
        report += f"║  • {finding:<43} ║\n"
    
    report += """╠═══════════════════════════════════════════════╣
║             EMAIL HEADER ANALYSIS             ║
╠═══════════════════════════════════════════════╣
"""
    
    for finding in header_findings:
        report += f"║  • {finding:<43} ║\n"
    
    report += """╠═══════════════════════════════════════════════╣
║              CONTENT ANALYSIS                 ║
╠═══════════════════════════════════════════════╣
"""
    
    for finding in content_findings:
        report += f"║  • {finding:<43} ║\n"
    
    report += f"""╠═══════════════════════════════════════════════╣
║               RECOMMENDATIONS                ║
╠═══════════════════════════════════════════════╣
"""
    
    recommendations = get_recommendation(risk_level, [])
    for rec in recommendations:
        report += f"║  {rec:<45} ║\n"
    
    report += f"""╠═══════════════════════════════════════════════╣
║               TECHNICAL DETAILS              ║
╠═══════════════════════════════════════════════╣
║  • URL Length: {url_details.get('length', 'N/A'):<6}                 ║
║  • Subdomains: {url_details.get('subdomain_count', 0):<2}                  ║
║  • HTTPS: {'Yes' if url_details.get('scheme') == 'https' else 'No':<10}       ║
║  • TLD: {url_details.get('tld', 'N/A'):<10}                ║
║  • SPF: {'Pass' if 'pass' in str(header_details.get('spf', '')).lower() else 'Fail/Missing':<15}║
╚═══════════════════════════════════════════════╝

Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
    """
    
    return report, total_score, risk_level, color