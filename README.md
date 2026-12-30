<img src="headercheck-banner.svg" alt="headercheck: checks HTTP security headers, cookie flags and version leaks" width="100%">

# headercheck

A small command-line tool that checks a web application's HTTP security headers, cookie flags and version leaks, and prints a short report.

## What it does

headercheck requests a URL, follows any redirects and inspects the responses. It reports on three things:

- **Security headers** that should be present: `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, and `Strict-Transport-Security` (HSTS) on HTTPS sites.
- **Information leaks**: headers such as `Server` or `X-Powered-By` that reveal the software and sometimes its version.
- **Cookie flags**: whether any cookie is missing the `Secure`, `HttpOnly` or `SameSite` protections.

It then prints a grouped report and a count of the issues found. The tool only reads the responses, so it is a passive check, the same as visiting the page in a browser.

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

- Checks four common security headers, with HSTS expected only when the final URL is HTTPS.
- Flags headers that disclose server software (`Server`, `X-Powered-By`).
- Checks every cookie separately for the `Secure`, `HttpOnly` and `SameSite` flags, including cookies set during a redirect.
- Groups the findings into a readable report with an issue count.
- JSON output (`--json`) for machine-readable results.
- Times out on slow hosts and returns a non-zero exit code on errors, so it can be used in scripts.

## Usage

Requires Python 3. Install the dependencies:

```
pip install -r requirements.txt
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

The checking logic lives in `checks.py` and is covered by unit tests. A few end-to-end tests run the whole tool against a local test server. Install the dev dependencies and run them with:

```
pip install -r requirements-dev.txt
python -m pytest
```

The same test server can be started by hand with `python testserver.py`.

## Limitations

- It checks that a header is present, not that its value is strong. A weak `Content-Security-Policy` still shows as `[PRESENT]`.
- It checks one URL at a time and does not crawl or log in.

## Changes in 1.2

- Changed: the report shows `[PRESENT]` instead of `[OK]`, to make clear the tool checks that a header is present, not that its value is strong.
- Added: pinned dependency versions, with test tooling split into `requirements-dev.txt`.

## Changes in 1.1

- Fixed: a weak cookie was missed when another cookie on the same page had the flags in place.
- Fixed: cookies set during a redirect were not checked.
- Fixed: a word such as "secure" in a cookie's name was read as the flag.
- Added: a timeout, exit codes, a license and more tests.

## Responsible use

Only run headercheck against systems you own or have explicit permission to test.

## License

MIT, see [LICENSE](LICENSE).
