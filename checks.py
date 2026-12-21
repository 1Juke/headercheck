SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
]

LEAK_HEADERS = [
    "Server",
    "X-Powered-By",
]

COOKIE_FLAGS = ["Secure", "HttpOnly", "SameSite"]

HSTS = "Strict-Transport-Security"


def expected_headers(url):
    if url.lower().startswith("https://"):
        return SECURITY_HEADERS + [HSTS]
    return SECURITY_HEADERS


def find_missing_headers(headers, wanted):
    missing = []
    for name in wanted:
        if name not in headers:
            missing.append(name)
    return missing


def cookie_name(cookie):
    return cookie.split(";")[0].split("=")[0].strip()


def find_missing_cookie_flags(cookie):
    attributes = []
    for part in cookie.split(";")[1:]:
        attributes.append(part.split("=")[0].strip().lower())

    missing = []
    for flag in COOKIE_FLAGS:
        if flag.lower() not in attributes:
            missing.append(flag)
    return missing


def collect_findings(url, headers, cookies):
    findings = []

    for name in find_missing_headers(headers, expected_headers(url)):
        findings.append({"type": "MISSING", "header": name})

    for name in LEAK_HEADERS:
        if name in headers:
            findings.append({"type": "LEAK", "header": name, "value": headers[name]})

    for cookie in cookies:
        for flag in find_missing_cookie_flags(cookie):
            finding = {"type": "WEAK", "cookie": cookie_name(cookie), "missing_flag": flag}
            if finding not in findings:
                findings.append(finding)

    return findings
