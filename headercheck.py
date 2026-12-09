import requests
import argparse
from checks import find_missing_headers


parser = argparse.ArgumentParser()
parser.add_argument("url")
args = parser.parse_args()

try:
    response = requests.get(args.url)
except requests.exceptions.RequestException:
    print(f"Error: could not reach {args.url}")
    exit()

print("=== Security header check ===")
print(f"Target: {args.url}")
print(f"Status: {response.status_code}")

issues = 0

security_headers = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
]

print("\nSecurity headers:")
missing = find_missing_headers(response.headers, security_headers)
issues += len(missing)
for name in security_headers:
    if name in missing:
        print(f"[MISSING] {name}")
    else:
        print(f"[OK]      {name}")

if args.url.startswith("https"):
    if "Strict-Transport-Security" in response.headers:
        print(f"[OK]      Strict-Transport-Security")
    else:
        print(f"[MISSING] Strict-Transport-Security")
        issues += 1

leak_headers = [
    "Server",
    "X-Powered-By",
]

print("\nInformational headers:")
for header in leak_headers:
    if header in response.headers:
        print(f"[LEAK]    {header}: {response.headers[header]}")
        issues += 1

cookie = response.headers.get("Set-Cookie")
if cookie:
    missing_flags = []
    for flag in ["Secure", "HttpOnly", "SameSite"]:
        if flag.lower() not in cookie.lower():
            missing_flags.append(flag)

    if missing_flags:
        print("\nCookie flags:")
        for flag in missing_flags:
            print(f"[WEAK]    Set-Cookie flag: {flag}")
            issues += 1

print(f"\n{issues} issues found.")