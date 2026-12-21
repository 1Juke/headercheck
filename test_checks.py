from checks import collect_findings, expected_headers, find_missing_cookie_flags, find_missing_headers

ALL_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Strict-Transport-Security": "max-age=31536000",
}


def test_finds_missing_header():
    headers = {"X-Frame-Options": "DENY"}
    wanted = ["X-Frame-Options", "Content-Security-Policy"]
    assert find_missing_headers(headers, wanted) == ["Content-Security-Policy"]


def test_hsts_is_expected_only_on_https():
    assert "Strict-Transport-Security" in expected_headers("https://example.com")
    assert "Strict-Transport-Security" not in expected_headers("http://example.com")


def test_no_findings_when_everything_is_in_place():
    cookies = ["session=abc; Secure; HttpOnly; SameSite=Lax"]
    assert collect_findings("https://example.com", ALL_HEADERS, cookies) == []


def test_reports_leaking_header_with_its_value():
    headers = {**ALL_HEADERS, "Server": "nginx"}
    findings = collect_findings("https://example.com", headers, [])
    assert findings == [{"type": "LEAK", "header": "Server", "value": "nginx"}]


def test_cookie_flags_are_case_insensitive():
    assert find_missing_cookie_flags("session=abc; secure; HTTPONLY; samesite=strict") == []


def test_flag_word_in_cookie_name_is_not_a_flag():
    assert find_missing_cookie_flags("insecure_session=abc; HttpOnly; SameSite=Lax") == ["Secure"]


def test_safe_cookie_does_not_hide_a_weak_one():
    cookies = ["theme=dark; Secure; HttpOnly; SameSite=Lax", "session=abc; Secure; HttpOnly"]
    findings = collect_findings("https://example.com", ALL_HEADERS, cookies)
    assert findings == [{"type": "WEAK", "cookie": "session", "missing_flag": "SameSite"}]


def test_same_cookie_is_reported_once():
    cookies = ["session=abc; Secure; HttpOnly", "session=def; Secure; HttpOnly"]
    assert len(collect_findings("https://example.com", ALL_HEADERS, cookies)) == 1
