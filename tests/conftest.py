import contextlib
import importlib
import io
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


# A running server with three registered voters, in an empty folder of its own.
@pytest.fixture
def voting(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    import registrar
    monkeypatch.setattr("builtins.input", lambda *_: "3")
    with contextlib.redirect_stdout(io.StringIO()):
        registrar.main()

    sys.modules.pop("server", None)
    server = importlib.import_module("server")
    server.MAX_VOTES_PER_SECOND = 1000
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.VotingServerHandler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    import admin
    import client
    url = f"http://127.0.0.1:{httpd.server_port}"
    monkeypatch.setattr(admin, "SERVER_BASE_URL", url)
    monkeypatch.setattr(client, "serverURL", url)
    yield server
    httpd.shutdown()
    httpd.server_close()
