# jwt-bola-scanner

A small Python CLI tool I built to check REST APIs for common JWT misconfigurations and basic BOLA / IDOR access control issues during manual testing.

## What it checks
- **JWT offline checks:**
  - `alg: none` or missing signature
  - Missing `exp` (expiration) claim
  - Weak HS256 signing secrets against a small built-in wordlist
- **Active endpoint checks (when `--url` is provided):**
  - Replays the token with `alg: none` to see if the endpoint still accepts it
  - Compares User A's response against an unauthenticated request and User B's token (`--secondary-token`) to flag possible BOLA / IDOR issues

## Setup
```bash
git clone [https://github.com/chandraprakash6a/jwt-bola-scanner.git](https://github.com/chandraprakash6a/jwt-bola-scanner.git)
cd jwt-bola-scanner
pip install -r requirements.txt
