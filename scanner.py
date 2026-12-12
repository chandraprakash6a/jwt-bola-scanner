cat << 'EOF' > scanner.py
#!/usr/bin/env python3
"""
jwt-bola-scanner: Quick CLI script to check REST APIs for common JWT issues
and basic BOLA / IDOR access control bugs.
"""

import argparse
import base64
import hashlib
import hmac
import json
import sys
from typing import Dict, List, Optional, Tuple
import requests

COMMON_WEAK_SECRETS = [
    "secret", "password", "123456", "changeme", "jwt_secret",
    "supersecret", "admin", "test", "development", "default"
]


def b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def parse_jwt(token: str) -> Tuple[Dict, Dict, str]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT format: expected 3 dot-separated parts.")
    header = json.loads(b64url_decode(parts[0]).decode("utf-8"))
    payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
    return header, payload, parts[2]


def audit_jwt_offline(token: str) -> List[str]:
    findings = []
    header, payload, signature = parse_jwt(token)
    alg = str(header.get("alg", "")).lower()

    if alg == "none" or not signature:
        findings.append("[HIGH] Token uses 'none' algorithm or has no signature.")

    if "exp" not in payload:
        findings.append("[MEDIUM] Token payload has no 'exp' (expiration) claim.")

    if alg == "hs256":
        signing_input = ".".join(token.strip().split(".")[:2]).encode("utf-8")
        for candidate in COMMON_WEAK_SECRETS:
            digest = hmac.new(candidate.encode("utf-8"), signing_input, hashlib.sha256).digest()
            if hmac.compare_digest(b64url_encode(digest), signature):
                findings.append(f"[CRITICAL] Token signed with weak HS256 secret: '{candidate}'")
                break

    return findings


def forge_alg_none_token(token: str) -> str:
    parts = token.strip().split(".")
    header = json.loads(b64url_decode(parts[0]).decode("utf-8"))
    header["alg"] = "none"
    forged_header = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    return f"{forged_header}.{parts[1]}."


def check_alg_none_replay(url: str, token: str, timeout: int = 8) -> Optional[str]:
    forged = forge_alg_none_token(token)
    try:
        resp = requests.get(url, headers={"Authorization": f"Bearer {forged}"}, timeout=timeout)
        if resp.status_code == 200:
            return f"[CRITICAL] Endpoint accepted unsigned 'alg:none' token (HTTP {resp.status_code})."
    except requests.RequestException as exc:
        return f"[INFO] Request error during alg:none check: {exc}"
    return None


def check_bola(url: str, token_a: str, token_b: Optional[str], timeout: int = 8) -> List[str]:
    """
    Checks if an endpoint owned by User A returns the same response without auth
    or when called with User B's token.
    """
    findings = []
    try:
        baseline = requests.get(url, headers={"Authorization": f"Bearer {token_a}"}, timeout=timeout)
        if baseline.status_code != 200:
            findings.append(f"[INFO] Owner token returned HTTP {baseline.status_code}; double-check the endpoint or ID.")
            return findings

        unauth = requests.get(url, timeout=timeout)
        if unauth.status_code == 200 and unauth.text == baseline.text:
            findings.append("[CRITICAL] Endpoint returned the same data without any auth token.")

        if token_b:
            cross_user = requests.get(url, headers={"Authorization": f"Bearer {token_b}"}, timeout=timeout)
            if cross_user.status_code == 200 and cross_user.text == baseline.text:
                findings.append("[CRITICAL] Possible BOLA/IDOR: User B accessed User A's resource (HTTP 200).")
            else:
                findings.append(f"[PASS] Cross-user request blocked (HTTP {cross_user.status_code}).")
    except requests.RequestException as exc:
        findings.append(f"[ERROR] Request failed: {exc}")

    return findings


def main() -> None:
    parser = argparse.ArgumentParser(description="Check REST APIs for common JWT flaws and BOLA/IDOR.")
    parser.add_argument("--token", required=True, help="Primary user JWT (User A)")
    parser.add_argument("--url", help="Target endpoint URL (e.g., https://api.example.com/v1/orders/101)")
    parser.add_argument("--secondary-token", help="Second user JWT (User B) for BOLA testing")
    args = parser.parse_args()

    print("=== JWT Offline Check ===")
    try:
        jwt_issues = audit_jwt_offline(args.token)
        if jwt_issues:
            for issue in jwt_issues:
                print(issue)
        else:
            print("[PASS] No obvious offline JWT issues found.")
    except ValueError as err:
        print(f"[ERROR] {err}")
        sys.exit(1)

    if args.url:
        print("\n=== Active Endpoint Checks ===")
        alg_none_result = check_alg_none_replay(args.url, args.token)
        if alg_none_result:
            print(alg_none_result)

        for result in check_bola(args.url, args.token, args.secondary_token):
            print(result)


if __name__ == "__main__":
    main()
EOF
chmod +x scanner.py
