<img src="headercheck-banner.svg" alt="headercheck: checks HTTP security headers, cookie flags and version leaks" width="100%">

# headercheck

A small command-line tool that checks a web application's HTTP security headers, cookie flags and version leaks, and prints a short report.

## What it does

headercheck sends a single GET request to a URL and inspects the response. It reports on three things:

- **Security headers** that should be present: `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, and `Strict-Transport-Security` (HSTS) on HTTPS sites.
- **Information leaks**: headers such as `Server` or `X-Powered-By` that reveal the software and its version.
- **Cookie flags**: whether a `Set-Cookie` is missing the `Secure`, `HttpOnly` or `SameSite` protections.

It then prints a grouped report and a count of the issues found. The tool only reads the response, so it is a passive check, the same as visiting the page in a browser.

## Example

```
$ python headercheck.py https://example.com
=== Security header check ===
Target: https://example.com
Status: 200

Security headers:
[MISSING] Content-Security-Policy
[MISSING] X-Frame-Options
[MISSING] X-Content-Type-Options
[MISSING] Strict-Transport-Security

Informational headers:
[LEAK]    Server: cloudflare

5 issues found.
```

## Features

- Checks four common security headers, with HSTS flagged only on HTTPS, where it is meaningful.
- Flags version-disclosing headers (`Server`, `X-Powered-By`).
- Checks `Set-Cookie` for the `Secure`, `HttpOnly` and `SameSite` flags.
- Groups the findings into a readable report with an issue count.
- JSON output (`--json`) for machine-readable results.
- Handles unreachable hosts gracefully instead of crashing.

## Usage

Requires Python 3 and the `requests` library:

```
pip install requests
```

Run it against a URL:

```
python headercheck.py https://example.com
```

For machine-readable output, add `--json`:

```
python headercheck.py https://example.com --json
```

## Tests

The checking logic lives in `checks.py` and is covered by automated tests. Run them with:

```
python -m pytest
```

A small local test server (`testserver.py`) is included for trying the tool against a server with known headers.

## Responsible use

Only run headercheck against systems you own or have explicit permission to test.
