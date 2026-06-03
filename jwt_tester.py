import jwt
import sys
import time
import base64
import json

# ANSI colors for output (optional, works on Windows/Mac/Linux)
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
RESET = "\033[0m"

def decode_token(token):
    """Decode JWT without verification to see header and payload"""
    try:
        # Split token into parts
        parts = token.split('.')
        if len(parts) != 3:
            print(f"{RED}[-] Invalid JWT format (should have 3 parts){RESET}")
            return None, None
        
        # Decode header and payload (base64url)
        header = json.loads(base64.urlsafe_b64decode(parts[0] + '=='))
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + '=='))
        return header, payload
    except Exception as e:
        print(f"{RED}[-] Failed to decode: {e}{RESET}")
        return None, None

def test_none_algorithm(token):
    """Test if server accepts 'alg': 'none' (no signature)"""
    print(f"\n{YELLOW}[*] Testing 'none' algorithm vulnerability...{RESET}")
    try:
        # Create a new token with alg: none, but same payload
        # We need to extract payload from original token
        _, original_payload = decode_token(token)
        if not original_payload:
            return
        
        # Craft token with alg: none (signature is empty)
        headers = {"alg": "none", "typ": "JWT"}
        fake_token = jwt.encode(original_payload, key="", algorithm="none", headers=headers)
        
        # Verify: PyJWT's decode with verify=False will still work but we want to see if it would be accepted
        # In a real attack, you'd send this fake_token to the server.
        print(f"{GREEN}[+] Crafted 'none' algorithm token: {fake_token[:50]}...{RESET}")
        print(f"{YELLOW}[!] Send this token to the server. If accepted, the vulnerability exists.{RESET}")
    except Exception as e:
        print(f"{RED}[-] Failed to create none-alg token: {e}{RESET}")

def test_weak_secret(token, wordlist_file="weak_passwords.txt"):
    """Brute‑force weak secret using dictionary"""
    print(f"\n{YELLOW}[*] Testing weak secret (dictionary attack)...{RESET}")
    try:
        with open(wordlist_file, "r") as f:
            secrets = [line.strip() for line in f if line.strip()]
        
        for secret in secrets:
            try:
                # Try to decode with this secret
                decoded = jwt.decode(token, secret, algorithms=["HS256"])
                print(f"{GREEN}[+] SECURITY FOUND! Secret is: {secret}{RESET}")
                print(f"{GREEN}[+] Decoded payload: {decoded}{RESET}")
                return secret
            except jwt.InvalidSignatureError:
                continue
            except Exception:
                continue
        print(f"{RED}[-] No weak secret found from wordlist{RESET}")
    except FileNotFoundError:
        print(f"{RED}[-] Wordlist file '{wordlist_file}' not found. Skipping.{RESET}")
    return None

def check_expiration(token):
    """Check if token is expired (based on 'exp' claim)"""
    print(f"\n{YELLOW}[*] Checking expiration...{RESET}")
    _, payload = decode_token(token)
    if not payload:
        return
    
    exp = payload.get("exp")
    if exp:
        current_time = int(time.time())
        if exp < current_time:
            print(f"{RED}[+] Token IS EXPIRED (exp: {exp}, now: {current_time}){RESET}")
        else:
            remaining = exp - current_time
            print(f"{GREEN}[-] Token is still valid for {remaining} seconds{RESET}")
    else:
        print(f"{YELLOW}[!] No 'exp' claim – token never expires (potential risk){RESET}")

def test_algorithm_confusion(token):
    """Attempt RS256 → HS256 confusion (if public key is known)"""
    print(f"\n{YELLOW}[*] Testing algorithm confusion (RS256→HS256)...{RESET}")
    print(f"{YELLOW}[!] This requires knowledge of the RSA public key. For demo, we only show the concept.{RESET}")
    print(f"{YELLOW}[!] If you have the public key as a string, you can try: jwt.decode(token, public_key, algorithms=['HS256']){RESET}")

def main():
    print(f"{GREEN}╔════════════════════════════════╗{RESET}")
    print(f"{GREEN}║      JWT Security Tester       ║{RESET}")
    print(f"{GREEN}╚════════════════════════════════╝{RESET}")
    
    token = input("Enter JWT token: ").strip()
    if not token:
        print(f"{RED}No token provided. Exiting.{RESET}")
        return
    
    # Show header and payload
    header, payload = decode_token(token)
    if header and payload:
        print(f"\n{GREEN}[+] Header:{RESET} {json.dumps(header, indent=2)}")
        print(f"{GREEN}[+] Payload:{RESET} {json.dumps(payload, indent=2)}")
    
    # Run tests
    test_none_algorithm(token)
    test_weak_secret(token)
    check_expiration(token)
    test_algorithm_confusion(token)
    
    print(f"\n{GREEN}[*] Testing complete.{RESET}")

if __name__ == "__main__":
    main()