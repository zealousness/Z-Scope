"""Serve the Linux project picker and assistant on one listener."""

from __future__ import annotations

import json
import os
import socket
from http import HTTPStatus
from typing import Any, cast
from urllib.parse import urlsplit

import click

from ..mcp.assistant import AssistantProvider
from ..mcp.assistant_forms import AssistantFormHandler, FormSessions
from ..mcp.http_server import ZScopeStreamableHttpServer
from ..mcp.security import is_loopback_bind_host


class AssistantHandler(AssistantFormHandler):
    def _web(self) -> None:
        from ..web.server import WEB_DIR, ZScopeHandler

        if (
            self.server.client_allowlist
            and self.client_address[0] not in self.server.client_allowlist
        ):
            self.send_error(403)
            return
        if self.server.auth_token:
            import base64
            import hmac

            header = self.headers.get("Authorization", "")
            expected = self.server.auth_token
            if header.startswith("Basic "):
                try:
                    password = (
                        base64.b64decode(header[6:], validate=True).decode().partition(":")[2]
                    )
                except (ValueError, UnicodeError):
                    password = ""
            else:
                password = header.removeprefix("Bearer ") if header.startswith("Bearer ") else ""
            if not hmac.compare_digest(password.encode(), expected.encode()):
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="Z-SCOPE"')
                self.end_headers()
                return
        # Delegate the already parsed request and its streams to the dashboard.
        handler = ZScopeHandler.__new__(ZScopeHandler)
        handler.__dict__.update(self.__dict__, directory=str(WEB_DIR))
        getattr(handler, "do_" + self.command)()
        self.close_connection = handler.close_connection

    def do_POST(self) -> None:
        if self._is_mcp_endpoint():
            origin = self.headers.get("Origin")
            if origin and urlsplit(origin).netloc != self.headers.get("Host"):
                self.send_error(403)
                return
            super().do_POST()
        else:
            self._web()

    def do_GET(self) -> None:
        if self._is_mcp_endpoint():
            super().do_GET()
        else:
            self._web()

    def do_PUT(self) -> None:
        if self._is_mcp_endpoint():
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"error": "Use POST for MCP requests."},
                extra_headers={"Allow": "POST, OPTIONS"},
            )
        else:
            self._web()

    do_PATCH = do_PUT
    do_HEAD = _web

    def do_DELETE(self) -> None:
        if not self._is_mcp_endpoint():
            self._web()
            return
        origin = self.headers.get("Origin")
        if origin and urlsplit(origin).netloc != self.headers.get("Host"):
            self.send_error(403)
            return
        if not self._authorize_request():
            return
        session = self.headers.get("Mcp-Session-Id", "")
        if not session:
            self.send_error(404)
            return
        self.forms.cancel(session)
        self.send_response(HTTPStatus.NO_CONTENT)
        self.end_headers()


class AssistantServer(ZScopeStreamableHttpServer):
    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.forms = FormSessions()

    @property
    def review_inbox(self) -> Any:
        return cast(AssistantProvider, self.provider).review_inbox

    @staticmethod
    def handler_type() -> type[AssistantHandler]:
        return AssistantHandler

    @property
    def project_library(self) -> Any:
        return cast(AssistantProvider, self.provider).library


def run(
    host: str,
    port: int,
    endpoint: str,
    token_env: str,
    allowlist: tuple[str, ...],
    auth_token: str = "",
) -> None:
    if token_env and auth_token:
        raise click.UsageError("Specify either --mcp-auth-token or --mcp-auth-token-env, not both")
    if auth_token and not auth_token.strip():
        raise click.UsageError("--mcp-auth-token must not be whitespace-only")
    token = auth_token if auth_token else (os.getenv(token_env, "") if token_env else "")
    if token_env and not token:
        raise click.UsageError("Configured token environment variable is empty")
    allowlist = tuple(item.strip() for item in allowlist if item.strip())
    generated = not is_loopback_bind_host(host) and not token and not allowlist
    if generated:
        import secrets

        token = secrets.token_urlsafe(32)
    endpoint = "/" + endpoint.strip("/")
    if endpoint == "/" or endpoint.startswith("/api/") or any(ch in endpoint for ch in "?#"):
        raise click.UsageError("Choose a dedicated MCP path such as /mcp")
    with AssistantServer(
        (host, port),
        cast(Any, AssistantProvider()),
        endpoint=endpoint,
        auth_token=token,
        client_allowlist=allowlist,
    ) as server:
        port = int(server.server_address[1])
        from ..web.dashboard_server import DashboardHttpServer

        display = (
            (DashboardHttpServer._detect_local_ip() or socket.gethostname())
            if host == "0.0.0.0"
            else host
        )
        base = f"http://{display}:{port}"
        settings: dict[str, Any] = {"type": "http", "url": base + endpoint}
        if token_env:
            settings["headers"] = {"Authorization": "Bearer ${" + token_env + "}"}
        elif auth_token:
            settings["headers"] = {"Authorization": "Bearer <configured-token>"}
        if generated:
            settings["headers"] = {"Authorization": "Bearer " + token}
            click.echo("Temporary WebUI password: " + token)
        click.echo(f"WebUI {base}/\nMCP {base}{endpoint}")
        if host in {"127.0.0.1", "localhost"}:
            click.echo(f"Windows SSH: ssh -N -L {port}:127.0.0.1:{port} {socket.gethostname()}")
        click.echo(json.dumps({"mcpServers": {"zscope": settings}}, indent=2))
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


@click.command()
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8765, type=click.IntRange(0, 65535), show_default=True)
@click.option("--mcp-endpoint", default="/mcp", show_default=True)
@click.option(
    "--mcp-auth-token",
    default="",
    help="Explicit bearer token / WebUI password for zscope-serve (avoids regenerating on restart). Mutually exclusive with --mcp-auth-token-env.",
)
@click.option("--mcp-auth-token-env", default="")
@click.option("--mcp-client-allowlist", multiple=True)
def main(
    host: str,
    port: int,
    mcp_endpoint: str,
    mcp_auth_token: str,
    mcp_auth_token_env: str,
    mcp_client_allowlist: tuple[str, ...],
) -> None:
    run(host, port, mcp_endpoint, mcp_auth_token_env, mcp_client_allowlist, auth_token=mcp_auth_token)


if __name__ == "__main__":
    main()
