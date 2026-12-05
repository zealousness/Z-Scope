import http.server
import socketserver
import threading
from urllib.request import urlopen

from zscope.web.dashboard_server import DashboardHttpServer, _ThreadingDashboardTCPServer


def test_dashboard_server_display_url_for_all_interfaces(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(
        DashboardHttpServer,
        "_detect_local_ip",
        staticmethod(lambda: "192.0.2.10"),
    )
    server = DashboardHttpServer(
        handler_class=socketserver.BaseRequestHandler,
        web_dir=tmp_path,
        host="0.0.0.0",
        port=9000,
    )

    assert server.display_urls() == ["http://localhost:9000", "http://192.0.2.10:9000"]
    assert (
        server.display_url()
        == "http://localhost:9000, http://192.0.2.10:9000 (bound to all interfaces)"
    )


def test_dashboard_server_display_url_for_explicit_host(tmp_path) -> None:
    server = DashboardHttpServer(
        handler_class=socketserver.BaseRequestHandler,
        web_dir=tmp_path,
        host="127.0.0.1",
        port=9001,
    )

    assert server.display_url() == "http://127.0.0.1:9001"


def test_dashboard_tcp_server_handles_concurrent_requests() -> None:
    slow_entered = threading.Event()
    release_slow = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/slow":
                slow_entered.set()
                release_slow.wait(timeout=5)
                body = b"slow"
            else:
                body = b"fast"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    with _ThreadingDashboardTCPServer(("127.0.0.1", 0), Handler) as httpd:
        assert httpd.request_queue_size >= 64
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{httpd.server_port}"
        slow_result: list[bytes] = []

        def fetch_slow() -> None:
            with urlopen(base + "/slow", timeout=5) as resp:
                slow_result.append(resp.read())

        slow_thread = threading.Thread(target=fetch_slow, daemon=True)
        slow_thread.start()
        try:
            assert slow_entered.wait(timeout=3)
            with urlopen(base + "/fast", timeout=2) as resp:
                assert resp.read() == b"fast"
        finally:
            release_slow.set()
            slow_thread.join(timeout=5)
            httpd.shutdown()
            thread.join(timeout=5)
        assert slow_result == [b"slow"]
