"""
Test startup without GUI authentication
"""
import sys
import os

# Mock the auth to succeed automatically
class MockAuthHandler:
    def __init__(self, root):
        self.is_authenticated = True

    def run_auth_flow(self):
        print("[TEST] Mock auth - automatically succeeding")
        return True

# Replace auth module before importing main_complete
import auth
auth.AuthHandler = MockAuthHandler

# Now test the rest of the startup
from premium import PremiumManager

print("[TEST] Testing PremiumManager initialization...")
try:
    pm = PremiumManager()
    print(f"[TEST] [OK] PremiumManager created")
    print(f"[TEST] Config: {pm.config}")
except Exception as e:
    print(f"[TEST] [X] PremiumManager error: {e}")
    import traceback
    traceback.print_exc()

print("\n[TEST] Testing token loading...")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

token_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "license.token")
if os.path.exists(token_file):
    with open(token_file, 'r') as f:
        token = f.read().strip()
        print(f"[TEST] [OK] Token loaded: {token[:16]}...")
else:
    print(f"[TEST] [X] Token file not found: {token_file}")

print("\n[TEST] If no errors above, the issue is in the GUI initialization after validation")
print("[TEST] Run the actual app and watch for errors in the console")
