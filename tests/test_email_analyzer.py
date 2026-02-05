import unittest
import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detectors import AdvancedHeaderAnalyzer, ContentAnalyzer

class TestEmailAnalyzer(unittest.TestCase):
   
    def setUp(self):
        """Set up before each test"""
        print(f"\n📧 Running Email Test: {self._testMethodName}")
        print("-" * 50)
    
    def test_01_spf_validation_failure(self):
        headers = """From: security@microsoft.com
To: user@example.com
Received-SPF: fail (microsoft.com)"""
        
        analyzer = AdvancedHeaderAnalyzer(headers)
        score, findings, details, risks = analyzer.analyze_advanced()
        
        self.assertGreater(score, 2, f"SPF failure should score >2, got {score}")
        self.assertIn("SPF validation FAILED", ''.join(findings))
        self.assertIn("spf_fail", risks)
        print(f"✓ SPF failure detected (Score: {score})")
    
    def test_02_sender_domain_mismatch(self):
        headers = """From: support@paypal.com
Return-Path: <bounces@different-domain.com>
Date: Mon, 15 Jan 2024 10:00:00 +0000"""
        
        analyzer = AdvancedHeaderAnalyzer(headers)
        score, findings, details, risks = analyzer.analyze_advanced()
        
        self.assertGreater(score, 2, f"Domain mismatch should score >2, got {score}")
        self.assertIn("Domain mismatch", ''.join(findings))
        print(f"✓ Domain mismatch detected (Score: {score})")
    
    def test_03_missing_dkim_signature(self):
        """Test 3: Detect missing DKIM signature"""
        headers = """From: noreply@google.com
To: user@gmail.com
Subject: Account Update"""
        
        analyzer = AdvancedHeaderAnalyzer(headers)
        score, findings, details, risks = analyzer.analyze_advanced()
        
        self.assertGreater(score, 1, f"Missing DKIM should score >1, got {score}")
        self.assertIn("DKIM signature missing", ''.join(findings))
        print(f"✓ Missing DKIM detected (Score: {score})")
    
    def test_04_suspicious_priority_headers(self):
        """Test 4: Detect suspicious priority headers"""
        headers = """From: alert@bank.com
X-Priority: 1
Priority: Urgent
X-MSMail-Priority: High"""
        
        analyzer = AdvancedHeaderAnalyzer(headers)
        score, findings, details, risks = analyzer.analyze_advanced()
        
        self.assertGreater(score, 0.5, f"Suspicious headers should score >0.5, got {score}")
        self.assertIn("High priority flag", ''.join(findings))
        print(f"✓ Suspicious headers detected (Score: {score})")
    
    def test_05_urgency_language_in_content(self):
        """Test 5: Detect urgency language in email content"""
        subject = "URGENT: Your Account Security Alert"
        body = """Dear User,

Your account has been accessed from an unrecognized device. 
You must verify your identity IMMEDIATELY or your account will be suspended.

Click here to verify: http://verify-account.com

Best regards,
Security Team"""
        
        analyzer = ContentAnalyzer(body, subject)
        score, findings = analyzer.analyze()
        
        self.assertGreater(score, 2, f"Urgency language should score >2, got {score}")
        self.assertIn("Urgency language", ''.join(findings))
        self.assertIn("Fear language", ''.join(findings))
        print(f"✓ Urgency language detected (Score: {score})")

def run_email_tests():
    """Run all email analyzer tests"""
    print("\n" + "="*60)
    print("EMAIL ANALYZER TEST SUITE (5 Tests)")
    print("="*60)
    
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(TestEmailAnalyzer)
    
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    print("\n" + "="*60)
    print("EMAIL TESTS SUMMARY")
    print("="*60)
    print(f"Tests Run: {result.testsRun}")
    print(f"Passed: {result.testsRun - len(result.failures) - len(result.errors)}")
    print(f"Failed: {len(result.failures)}")
    
    return result.wasSuccessful()

if __name__ == "__main__":
    success = run_email_tests()
    sys.exit(0 if success else 1)