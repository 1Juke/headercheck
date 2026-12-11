import requests
import argparse
import json
from checks import find_missing_headers

parser = argparse.ArgumentParser()
parser.add_argument("url")
parser.add_argument("--json", action="store_true")
args = parser.parse_args()

try:
    response = requests.get(args.url)
except requests.exceptions.RequestException:
    print(f"Error: could not reach {args.url}")
    exit()

security_headers = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
]

leak_headers = [
    "Server",
    "X-Powered-By",
]

missing = find_missing_headers(response.headers, security_headers)
cookie = response.headers.get("Set-Cookie")

# Collect findings
findings = []

for name in missing:
    findings.append({"type": "MISSING", "header": name})

if args.url.startswith("https") and "Strict-Transport-Security" not in response.headers:
    findings.append({"type": "MISSING", "header": "Strict-Transport-Security"})

for header in leak_headers:
    if header in response.headers:
        findings.append({"type": "LEAK", "header": header, "value": response.headers[header]})

if cookie:
    for flag in ["Secure", "HttpOnly", "SameSite"]:
        if flag.lower() not in cookie.lower():
            findings.append({"type": "WEAK", "header": f"Set-Cookie flag: {flag}"})

# JSON output
if args.json:
    result = {
        "target": args.url,
        "status": response.status_code,
        "issues": len(findings),
        "findings": findings,
    }
    print(json.dumps(result, indent=2))
    exit()

# Text report
print("=== Security header check ===")
print(f"Target: {args.url}")
print(f"Status: {response.status_code}")

print("\nSecurity headers:")
for name in security_headers:
    if name in missing:
        print(f"[MISSING] {name}")
    else:
        print(f"[OK]      {name}")

if args.url.startswith("https"):
    if "Strict-Transport-Security" in response.headers:
        print("[OK]      Strict-Transport-Security")
    else:
        print("[MISSING] Strict-Transport-Security")

print("\nInformational headers:")
for header in leak_headers:
    if header in response.headers:
        print(f"[LEAK]    {header}: {response.headers[header]}")

if cookie:
    missing_flags = []
    for flag in ["Secure", "HttpOnly", "SameSite"]:
        if flag.lower() not in cookie.lower():
            missing_flags.append(flag)
    if missing_flags:
        print("\nCookie flags:")
        for flag in missing_flags:
            print(f"[WEAK]    Set-Cookie flag: {flag}")

print(f"\n{len(findings)} issues found.")