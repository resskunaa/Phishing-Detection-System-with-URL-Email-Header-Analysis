import unittest
import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detectors import AdvancedURLAnalyzer

class TestURLAnalyzer(unittest.TestCase):
    """5 URL Analysis Tests"""
    
    def setUp(self):
        print(f"\n🔗 Running URL Test: {self._testMethodName}")
        print("-" * 50)
    
    def test_01_phishing_url_with_suspicious_tld(self):
        """Test 1: Detect phishing URL with .tk domain"""
        url = "http://login-microsoft-verify.tk/account"
        analyzer = AdvancedURLAnalyzer(url)
        score, findings, details, risks = analyzer.analyze_advanced()
        
        self.assertGreater(score, 5, f"Phishing URL should score >5, got {score}")
        self.assertIn("Suspicious TLD", ''.join(findings))
        self.assertIn("suspicious_tld", risks)
        print(f"✓ Phishing URL detected (Score: {score})")
    
    def test_02_safe_https_url(self):
        """Test 2: Safe HTTPS URL should have low score"""
        url = "https://www.google.com"
        analyzer = AdvancedURLAnalyzer(url)
        score, findings, details, risks = analyzer.analyze_advanced()

        self.assertLess(score, 3, f"Safe URL should score <3, got {score}")
        self.assertEqual(details['scheme'], 'https')
        print(f"✓ Safe URL verified (Score: {score})")
    
    def test_03_ip_address_in_url(self):
        """Test 3: Detect IP address instead of domain"""
        url = "http://192.168.1.1/login.php"
        analyzer = AdvancedURLAnalyzer(url)
        score, findings, details, risks = analyzer.analyze_advanced()

        self.assertGreater(score, 3, f"IP URL should score >3, got {score}")
        self.assertIn("IP address", ''.join(findings))
        self.assertIn("ip_address", risks)
        print(f"✓ IP address detected (Score: {score})")
    
    def test_04_typosquatting_attack(self):
        """Test 4: Detect typosquatting (go0gle.com)"""
        url = "https://go0gle.com/login"
        analyzer = AdvancedURLAnalyzer(url)
        score, findings, details, risks = analyzer.analyze_advanced()

        self.assertGreater(score, 3, f"Typosquatting should score >3, got {score}")
        self.assertIn("Typosquatting", ''.join(findings))
        print(f"✓ Typosquatting detected (Score: {score})")
    
    def test_05_url_with_phishing_keywords(self):
        """Test 5: Detect phishing keywords in URL"""
        url = "http://secure-verify-account-update.com/login"
        analyzer = AdvancedURLAnalyzer(url)
        score, findings, details, risks = analyzer.analyze_advanced()

        self.assertGreater(score, 2, f"Phishing keywords should score >2, got {score}")
        self.assertIn("Suspicious keywords", ''.join(findings))
        print(f"✓ Phishing keywords detected (Score: {score})")

def run_url_tests():
    """Run all URL analyzer tests"""
    print("\n" + "="*60)
    print("URL ANALYZER TEST SUITE (5 Tests)")
    print("="*60)
    
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(TestURLAnalyzer)
    
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    print("\n" + "="*60)
    print("URL TESTS SUMMARY")
    print("="*60)
    print(f"Tests Run: {result.testsRun}")
    print(f"Passed: {result.testsRun - len(result.failures) - len(result.errors)}")
    print(f"Failed: {len(result.failures)}")
    
    return result.wasSuccessful()

if __name__ == "__main__":
    success = run_url_tests()
    sys.exit(0 if success else 1)