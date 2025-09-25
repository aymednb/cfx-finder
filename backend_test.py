#!/usr/bin/env python3

import requests
import sys
import os
from datetime import datetime
import json

class FiveMScriptRecoveryTester:
    def __init__(self, base_url="https://fivem-unlocker-1.preview.emergentagent.com"):
        self.base_url = base_url
        self.tests_run = 0
        self.tests_passed = 0
        self.test_results = []

    def log_test(self, name, success, details=""):
        """Log test result"""
        self.tests_run += 1
        if success:
            self.tests_passed += 1
            print(f"✅ {name} - PASSED")
        else:
            print(f"❌ {name} - FAILED: {details}")
        
        self.test_results.append({
            "test": name,
            "success": success,
            "details": details,
            "timestamp": datetime.now().isoformat()
        })

    def test_health_endpoint(self):
        """Test health check endpoint"""
        try:
            response = requests.get(f"{self.base_url}/api/health", timeout=10)
            success = response.status_code == 200
            details = f"Status: {response.status_code}"
            if success:
                data = response.json()
                details += f", Response: {data}"
            self.log_test("Health Check", success, details)
            return success
        except Exception as e:
            self.log_test("Health Check", False, str(e))
            return False

    def test_root_endpoint(self):
        """Test root endpoint"""
        try:
            response = requests.get(f"{self.base_url}/", timeout=10)
            success = response.status_code == 200
            details = f"Status: {response.status_code}"
            if success:
                data = response.json()
                details += f", Message: {data.get('message', 'N/A')}"
            self.log_test("Root Endpoint", success, details)
            return success
        except Exception as e:
            self.log_test("Root Endpoint", False, str(e))
            return False

    def create_test_fxap_file(self):
        """Create a test FXAP file for testing"""
        # Create a simple FXAP file with encrypted Lua content
        lua_content = """-- Test Lua Script
local function testFunction()
    print("Hello FiveM!")
    return true
end

RegisterCommand("test", function()
    testFunction()
end, false)
"""
        
        # Simple XOR encryption with key "test"
        key = "test"
        encrypted_data = bytearray()
        for i, byte in enumerate(lua_content.encode('utf-8')):
            encrypted_data.append(byte ^ ord(key[i % len(key)]))
        
        # Add FXAP header
        fxap_data = b'FXAP\x01\x00' + bytes(encrypted_data)
        
        return fxap_data, "test_script.fxap"

    def test_decrypt_endpoint_no_files(self):
        """Test decrypt endpoint with no files"""
        try:
            response = requests.post(f"{self.base_url}/api/decrypt", timeout=10)
            # Should return 422 for missing required files
            success = response.status_code == 422
            details = f"Status: {response.status_code}"
            self.log_test("Decrypt No Files", success, details)
            return success
        except Exception as e:
            self.log_test("Decrypt No Files", False, str(e))
            return False

    def test_decrypt_endpoint_invalid_file(self):
        """Test decrypt endpoint with invalid file"""
        try:
            # Create a non-FXAP file
            invalid_data = b"This is not a valid FXAP file"
            files = {'files': ('invalid.txt', invalid_data, 'text/plain')}
            data = {'cfx_key': ''}
            
            response = requests.post(f"{self.base_url}/api/decrypt", files=files, data=data, timeout=10)
            success = response.status_code == 200
            
            if success:
                result = response.json()
                # Should have 1 result with success=False
                expected_failure = (
                    result.get('total_files') == 1 and 
                    result.get('successful_decryptions') == 0 and
                    len(result.get('results', [])) == 1 and
                    not result['results'][0]['success']
                )
                success = expected_failure
                details = f"Status: {response.status_code}, Results: {result}"
            else:
                details = f"Status: {response.status_code}"
                
            self.log_test("Decrypt Invalid File", success, details)
            return success
        except Exception as e:
            self.log_test("Decrypt Invalid File", False, str(e))
            return False

    def test_decrypt_endpoint_valid_fxap(self):
        """Test decrypt endpoint with valid FXAP file"""
        try:
            # Create test FXAP file
            fxap_data, filename = self.create_test_fxap_file()
            
            files = {'files': (filename, fxap_data, 'application/octet-stream')}
            data = {'cfx_key': 'test'}  # Use the same key we encrypted with
            
            response = requests.post(f"{self.base_url}/api/decrypt", files=files, data=data, timeout=10)
            success = response.status_code == 200
            
            if success:
                result = response.json()
                # Check if decryption was successful
                has_results = len(result.get('results', [])) > 0
                details = f"Status: {response.status_code}, Total files: {result.get('total_files')}, Successful: {result.get('successful_decryptions')}"
                
                if has_results:
                    first_result = result['results'][0]
                    details += f", First result success: {first_result.get('success')}"
                    if first_result.get('content'):
                        details += f", Content length: {len(first_result['content'])}"
                
                success = has_results
            else:
                details = f"Status: {response.status_code}"
                
            self.log_test("Decrypt Valid FXAP", success, details)
            return success
        except Exception as e:
            self.log_test("Decrypt Valid FXAP", False, str(e))
            return False

    def test_decrypt_endpoint_with_cfx_key(self):
        """Test decrypt endpoint with CFX key"""
        try:
            # Use the sample FXAP file if it exists
            sample_file_path = "/app/sample.fxap"
            if os.path.exists(sample_file_path):
                with open(sample_file_path, 'rb') as f:
                    fxap_data = f.read()
                filename = "sample.fxap"
            else:
                # Use our test file
                fxap_data, filename = self.create_test_fxap_file()
            
            files = {'files': (filename, fxap_data, 'application/octet-stream')}
            data = {'cfx_key': 'cfx_test_key_12345'}  # Test CFX key
            
            response = requests.post(f"{self.base_url}/api/decrypt", files=files, data=data, timeout=10)
            success = response.status_code == 200
            
            if success:
                result = response.json()
                details = f"Status: {response.status_code}, Total: {result.get('total_files')}, Success: {result.get('successful_decryptions')}"
                
                if result.get('results'):
                    first_result = result['results'][0]
                    if first_result.get('method_used'):
                        details += f", Method: {first_result['method_used']}"
            else:
                details = f"Status: {response.status_code}"
                
            self.log_test("Decrypt with CFX Key", success, details)
            return success
        except Exception as e:
            self.log_test("Decrypt with CFX Key", False, str(e))
            return False

    def test_decrypt_multiple_files(self):
        """Test decrypt endpoint with multiple files"""
        try:
            # Create two test files
            fxap_data1, filename1 = self.create_test_fxap_file()
            fxap_data2, filename2 = self.create_test_fxap_file()
            filename2 = "test_script2.fxap"
            
            files = [
                ('files', (filename1, fxap_data1, 'application/octet-stream')),
                ('files', (filename2, fxap_data2, 'application/octet-stream'))
            ]
            data = {'cfx_key': 'test'}
            
            response = requests.post(f"{self.base_url}/api/decrypt", files=files, data=data, timeout=10)
            success = response.status_code == 200
            
            if success:
                result = response.json()
                expected_files = result.get('total_files') == 2
                has_results = len(result.get('results', [])) == 2
                success = expected_files and has_results
                details = f"Status: {response.status_code}, Files: {result.get('total_files')}, Results: {len(result.get('results', []))}"
            else:
                details = f"Status: {response.status_code}"
                
            self.log_test("Decrypt Multiple Files", success, details)
            return success
        except Exception as e:
            self.log_test("Decrypt Multiple Files", False, str(e))
            return False

    def run_all_tests(self):
        """Run all backend tests"""
        print("🚀 Starting FiveM Script Recovery Backend Tests")
        print(f"🌐 Testing against: {self.base_url}")
        print("=" * 60)
        
        # Basic connectivity tests
        if not self.test_health_endpoint():
            print("❌ Health check failed - backend may be down")
            return False
            
        self.test_root_endpoint()
        
        # API functionality tests
        self.test_decrypt_endpoint_no_files()
        self.test_decrypt_endpoint_invalid_file()
        self.test_decrypt_endpoint_valid_fxap()
        self.test_decrypt_endpoint_with_cfx_key()
        self.test_decrypt_multiple_files()
        
        # Print summary
        print("=" * 60)
        print(f"📊 Test Summary: {self.tests_passed}/{self.tests_run} tests passed")
        
        if self.tests_passed == self.tests_run:
            print("🎉 All tests passed!")
            return True
        else:
            print(f"⚠️  {self.tests_run - self.tests_passed} tests failed")
            return False

    def get_test_results(self):
        """Get detailed test results"""
        return {
            "total_tests": self.tests_run,
            "passed_tests": self.tests_passed,
            "failed_tests": self.tests_run - self.tests_passed,
            "success_rate": (self.tests_passed / self.tests_run * 100) if self.tests_run > 0 else 0,
            "results": self.test_results
        }

def main():
    """Main test function"""
    tester = FiveMScriptRecoveryTester()
    
    try:
        success = tester.run_all_tests()
        
        # Save detailed results
        results = tester.get_test_results()
        with open('/app/backend_test_results.json', 'w') as f:
            json.dump(results, f, indent=2)
        
        return 0 if success else 1
        
    except KeyboardInterrupt:
        print("\n⏹️  Tests interrupted by user")
        return 1
    except Exception as e:
        print(f"\n💥 Unexpected error: {str(e)}")
        return 1

if __name__ == "__main__":
    sys.exit(main())