"""
Quick test script to verify token validation works without GUI
"""
import json
import urllib.request
import urllib.error
import sys
import os

def get_client_fingerprint():
    """Generate client fingerprint."""
    import platform
    import socket
    import hashlib
    return hashlib.sha256(
        f"{platform.node()}{platform.machine()}{socket.gethostname()}".encode()
    ).hexdigest()

def load_token():
    """Load token from file."""
    token_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "license.token")
    print(f"[TEST] Loading token from: {token_file}")
    if os.path.exists(token_file):
        with open(token_file, 'r') as f:
            token = f.read().strip()
            print(f"[TEST] Token loaded: {token[:16]}...")
            return token
    else:
        print(f"[TEST] [X] Token file not found!")
        return None

def validate_token(token):
    """Validate token against API."""
    API_URL = "http://localhost/eoproduct/api/verify_token.php"

    try:
        print(f"[TEST] Validating token: {token[:16]}...")
        print(f"[TEST] API URL: {API_URL}")

        data = json.dumps({
            'token': token,
            'client_fingerprint': get_client_fingerprint()
        }).encode('utf-8')

        req = urllib.request.Request(API_URL, data=data,
                                    headers={'Content-Type': 'application/json'})

        with urllib.request.urlopen(req, timeout=15) as response:
            response_text = response.read().decode('utf-8')
            print(f"[TEST] Raw response: {response_text}")

            result = json.loads(response_text)
            print(f"[TEST] Parsed result: {result}")

            if result.get('success') and result.get('data', {}).get('valid'):
                license_data = result['data']
                print(f"\n[TEST] ========================================")
                print(f"[TEST] [OK] TOKEN VALIDATION SUCCESSFUL!")
                print(f"[TEST] ========================================")
                print(f"[TEST] License Type: {license_data['license_type']}")
                print(f"[TEST] Messages Remaining: {license_data['messages_remaining']}")
                print(f"[TEST] Expires: {license_data['expires_at']}")
                print(f"[TEST] Days Until Expiry: {license_data['days_until_expiry']}")
                print(f"[TEST] ========================================\n")
                return True
            else:
                print(f"[TEST] [X] Token validation failed: {result.get('message')}")
                return False

    except urllib.error.HTTPError as e:
        print(f"[TEST] [X] HTTP Error {e.code}: {e.reason}")
        return False
    except Exception as e:
        print(f"[TEST] [X] Validation error: {e}")
        return False

if __name__ == "__main__":
    print("\n" + "="*50)
    print(" TOKEN VALIDATION TEST")
    print("="*50 + "\n")

    token = load_token()
    if token:
        success = validate_token(token)
        sys.exit(0 if success else 1)
    else:
        print("[TEST] [X] Cannot proceed without token")
        sys.exit(1)
