import argparse
import json
import sys

import requests

from checks import collect_findings, expected_headers

TIMEOUT_SECONDS = 10


def fetch(url):
    response = requests.get(url, timeout=TIMEOUT_SECONDS)
    cookies = []
    for step in response.history + [response]:
        cookies.extend(step.raw.headers.getlist("Set-Cookie"))
    return response, cookies


def print_json(url, response, findings):
    result = {
        "target": url,
        "final_url": response.url,
        "status": response.status_code,
        "issues": len(findings),
        "findings": findings,
    }
    print(json.dumps(result, indent=2))


def print_report(url, response, findings):
    missing = [f["header"] for f in findings if f["type"] == "MISSING"]
    leaks = [f for f in findings if f["type"] == "LEAK"]
    weak = [f for f in findings if f["type"] == "WEAK"]

    print("=== Security header check ===")
    print(f"Target: {url}")
    if response.history:
        print(f"Redirected to: {response.url}")
    print(f"Status: {response.status_code}")

    print("\nSecurity headers:")
    for name in expected_headers(response.url):
        if name in missing:
            print(f"[MISSING] {name}")
        else:
            print(f"[OK]      {name}")

    if leaks:
        print("\nInformational headers:")
        for leak in leaks:
            print(f"[LEAK]    {leak['header']}: {leak['value']}")

    if weak:
        print("\nCookie flags:")
        for item in weak:
            print(f"[WEAK]    {item['cookie']}: missing {item['missing_flag']}")

    word = "issue" if len(findings) == 1 else "issues"
    print(f"\n{len(findings)} {word} found.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check HTTP security headers and cookie flags.")
    parser.add_argument("url")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)

    if not args.url.lower().startswith(("http://", "https://")):
        parser.error("the URL must start with http:// or https://")

    try:
        response, cookies = fetch(args.url)
    except requests.exceptions.RequestException:
        print(f"Error: could not reach {args.url}", file=sys.stderr)
        return 1

    findings = collect_findings(response.url, response.headers, cookies)

    if args.json:
        print_json(args.url, response, findings)
    else:
        print_report(args.url, response, findings)
    return 0


if __name__ == "__main__":
    sys.exit(main())
