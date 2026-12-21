import json
import threading
from http.server import HTTPServer

import pytest

from headercheck import main
from testserver import DemoHandler


@pytest.fixture
def server_url():
    server = HTTPServer(("127.0.0.1", 0), DemoHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def test_finds_cookie_set_during_redirect(server_url, capsys):
    assert main([server_url + "/old", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    weak_cookies = {f["cookie"] for f in result["findings"] if f["type"] == "WEAK"}
    assert result["final_url"] == server_url + "/"
    assert weak_cookies == {"visit", "sessionid"}


def test_unreachable_host_returns_error_code(capsys):
    assert main(["http://127.0.0.1:9"]) == 1
    assert "could not reach" in capsys.readouterr().err


def test_url_without_scheme_is_rejected():
    with pytest.raises(SystemExit) as error:
        main(["example.com"])
    assert error.value.code == 2
