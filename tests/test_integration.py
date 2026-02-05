"""
Integration tests for complete phishing analysis
5 comprehensive integration tests
"""

import unittest
import sys
import os

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detectors import AdvancedURLAnalyzer, AdvancedHeaderAnalyzer, ContentAnalyzer
from utils import generate_comprehensive_report

class TestIntegration(unittest.TestCase):
   
    def setUp(self):
        print(f"\n🔄 Running Integration Test: {self._testMethodName}")
        print("-" * 50)
    
    def test_01_complete_phishing_scenario(self):
        """Test 1: Complete phishing email analysis"""
        # Phishing URL
        url = "http://secure-login-paypal.tk/verify"
        url_analyzer = AdvancedURLAnalyzer(url)
        url_score, url_findings, url_details, url_risks = url_analyzer.analyze_advanced()
        
        # Phishing headers
        headers = """From: security@paypal.com
To: customer@gmail.com
Return-Path: <bounce@different-server.com>
Received-SPF: fail
X-Priority: 1"""
        
        header_analyzer = AdvancedHeaderAnalyzer(headers)
        header_score, header_findings, header_details, header_risks = header_analyzer.analyze_advanced()
        
        # Phishing content
        content = """URGENT SECURITY ALERT!

Dear PayPal User,

We detected unusual activity on your account. 
Your account will be SUSPENDED unless you verify your identity immediately.

CLICK HERE to verify: http://secure-login-paypal.tk/verify

Do not ignore this warning!
PayPal Security Team"""
        
        content_analyzer = ContentAnalyzer(content)
        content_score, content_findings = content_analyzer.analyze()
        
        total_score = url_score + header_score + content_score
        
        # Should be high risk
        self.assertGreater(total_score, 8, f"Phishing should score >8, got {total_score}")
        print(f"✓ Complete phishing analysis (Total Score: {total_score})")
    
    def test_02_safe_email_scenario(self):
        """Test 2: Safe/legitimate email analysis"""
        # Safe URL
        url = "https://docs.google.com/document"
        url_analyzer = AdvancedURLAnalyzer(url)
        url_score = url_analyzer.analyze_advanced()[0]
        
        # Legitimate headers
        headers = """From: docs-noreply@google.com
To: user@gmail.com
Subject: Document Shared with You
Date: Mon, 15 Jan 2024 14:30:00 +0000
Received-SPF: pass
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed"""
        
        header_analyzer = AdvancedHeaderAnalyzer(headers)
        header_score = header_analyzer.analyze_advanced()[0]
        
        # Normal content
        content = """Hello,

John Doe has shared a document with you:
"Project Proposal"

View document: https://docs.google.com/document/abc123

Thanks,
Google Docs Team"""
        
        content_analyzer = ContentAnalyzer(content)
        content_score = content_analyzer.analyze()[0]
        
        total_score = url_score + header_score + content_score
        
        # Should be low risk
        self.assertLess(total_score, 6, f"Safe email should score <6, got {total_score}")
        print(f"✓ Safe email analysis (Total Score: {total_score})")
    
    def test_03_edge_case_empty_url(self):
        """Test 3: Handle empty URL input"""
        url = ""
        analyzer = AdvancedURLAnalyzer(url)
        
        # Should not crash
        score, findings, details, risks = analyzer.analyze_advanced()
        self.assertIsInstance(score, (int, float))
        self.assertIsInstance(findings, list)
        print(f"✓ Empty URL handled (Score: {score})")
    
    def test_04_invalid_email_headers(self):
        """Test 4: Handle malformed email headers"""
        headers = "This is not a proper email header"
        analyzer = AdvancedHeaderAnalyzer(headers)
        
        # Should handle gracefully
        score, findings, details, risks = analyzer.analyze_advanced()
        self.assertIsInstance(score, (int, float))
        print(f"✓ Invalid headers handled (Score: {score})")
    
    def test_05_report_generation_function(self):
        """Test 5: Test complete report generation"""
        # Sample analysis results
        url_score = 6.5
        url_findings = ["Suspicious TLD detected: .tk", "No HTTPS (insecure connection)"]
        url_details = {
            "length": 42,
            "subdomain_count": 2,
            "scheme": "http",
            "tld": ".tk",
            "entropy": 3.2
        }
        url_risks = ["suspicious_tld", "no_https"]
        
        header_score = 4.0
        header_findings = ["SPF validation FAILED", "DKIM signature missing"]
        header_details = {
            "spf": "fail",
            "dkim": False,
            "received_count": 3
        }
        header_risks = ["spf_fail", "no_dkim"]
        
        content_score = 3.0
        content_findings = [
            "Urgency language: urgent, immediate",
            "Fear language: suspended",
            "Request for personal info: password"
        ]
        
        # Generate report
        report, total_score, risk_level, color = generate_comprehensive_report(
            url_score, url_findings, url_details, url_risks,
            header_score, header_findings, header_details, header_risks,
            content_score, content_findings
        )
        
        # Verify report
        self.assertIsInstance(report, str)
        self.assertGreater(len(report), 200)
        self.assertIn("PHISHING ANALYSIS REPORT", report)
        self.assertIn(risk_level, report)
        print(f"✓ Report generated (Length: {len(report)} chars, Risk: {risk_level})")

def run_integration_tests():
    """Run all integration tests"""
    print("\n" + "="*60)
    print("INTEGRATION TEST SUITE (5 Tests)")
    print("="*60)
    
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(TestIntegration)
    
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    print("\n" + "="*60)
    print("INTEGRATION TESTS SUMMARY")
    print("="*60)
    print(f"Tests Run: {result.testsRun}")
    print(f"Passed: {result.testsRun - len(result.failures) - len(result.errors)}")
    print(f"Failed: {len(result.failures)}")
    
    return result.wasSuccessful()

if __name__ == "__main__":
    success = run_integration_tests()
    sys.exit(0 if success else 1)