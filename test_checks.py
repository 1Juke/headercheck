from checks import find_missing_headers

def test_finds_missing_header():
    headers = {"X-Frame-Options": "DENY"}
    wanted = ["X-Frame-Options", "Content-Security-Policy"]
    result = find_missing_headers(headers, wanted)
    assert result == ["Content-Security-Policy"]