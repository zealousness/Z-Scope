"""Stream one MCP elicitation on the originating Assistant tools/call response."""

from __future__ import annotations

from dataclasses import dataclass, field
from http import HTTPStatus
import json
import secrets
import threading
import time
from typing import Any, cast

from .assistant_reviews import FORM
from .http_server import JsonRpcPayload, RejectedClientResponse, ZScopeMcpHttpHandler


@dataclass
class _Question:
    session: str
    call: str | int
    event: threading.Event = field(default_factory=threading.Event)
    answer: dict[str, Any] = field(default_factory=dict)


class FormSessions:
    """Only clients declaring form support receive an MCP session ID."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, float] = {}
        self._waiting: dict[str, _Question] = {}

    def create(self) -> str:
        with self._lock:
            now = time.monotonic()
            self._sessions = {s: t for s, t in self._sessions.items() if t > now}
            session = secrets.token_urlsafe(32)
            self._sessions[session] = now + 86400
            return session

    def active(self, session: str) -> bool:
        with self._lock:
            if self._sessions.get(session, 0) <= time.monotonic():
                return False
            self._sessions[session] = time.monotonic() + 86400
            return True

    def cancel(self, session: str, call: Any = None) -> None:
        with self._lock:
            if call is None:
                self._sessions.pop(session, None)
            for question in self._waiting.values():
                if question.session == session and (call is None or question.call == call):
                    question.answer = {}
                    question.event.set()

    def answer(self, session: str, message: dict[str, Any]) -> bool:
        with self._lock:
            question = self._waiting.get(str(message.get("id")))
            if not question or question.session != session or question.event.is_set():
                return False
            result = message.get("result")
            if isinstance(result, dict) and "error" not in message:
                question.answer = result
            question.event.set()
            return True

    def ask(
        self, handler: AssistantFormHandler, session: str, call: str | int, params: dict[str, Any]
    ) -> dict[str, Any]:
        key, question = secrets.token_urlsafe(24), _Question(session, call)
        with self._lock:
            if session not in self._sessions:
                return {}
            self._waiting[key] = question
        try:
            handler.start_form(
                {"jsonrpc": "2.0", "id": key, "method": "elicitation/create", "params": params}
            )
            return question.answer if question.event.wait(timeout=300) else {}
        finally:
            with self._lock:
                self._waiting.pop(key, None)


class AssistantFormHandler(ZScopeMcpHttpHandler):
    _streaming = False
    _new_session = ""

    @property
    def forms(self) -> FormSessions:
        return cast(FormSessions, getattr(self.server, "forms"))

    def _authorize_request(self) -> bool:
        if not super()._authorize_request():
            return False
        session = self.headers.get("Mcp-Session-Id", "")
        if session and self._is_mcp_endpoint() and not self.forms.active(session):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "MCP session expired"})
            return False
        return True

    def _handle_payload(self, payload: JsonRpcPayload) -> JsonRpcPayload | None:
        session = self.headers.get("Mcp-Session-Id", "")
        if isinstance(payload, list):
            return super()._handle_payload(payload)
        method = payload.get("method")
        params = payload.get("params")
        params = params if isinstance(params, dict) else {}
        if method == "initialize":
            result = super()._handle_payload(payload)
            capabilities = params.get("capabilities", {})
            form = capabilities.get("elicitation") if isinstance(capabilities, dict) else None
            if (
                isinstance(result, dict)
                and result.get("result", {}).get("protocolVersion") == "2025-06-18"
                and isinstance(form, dict)
                and (not form or isinstance(form.get("form"), dict))
            ):
                self._new_session = self.forms.create()
            return result
        if (
            "method" not in payload
            and "id" in payload
            and ("result" in payload or "error" in payload)
        ):
            if (
                payload.get("jsonrpc") != "2.0"
                or not session
                or not self.forms.answer(session, payload)
            ):
                raise RejectedClientResponse("No matching open confirmation form")
            return None
        if session and method == "notifications/cancelled" and params.get("requestId") is not None:
            self.forms.cancel(session, params["requestId"])
        call = payload.get("id")
        if (
            session
            and method == "tools/call"
            and isinstance(call, (str, int))
            and "text/event-stream" in self.headers.get("Accept", "")
        ):
            reset = FORM.set((session, lambda schema: self.forms.ask(self, session, call, schema)))
            try:
                return super()._handle_payload(payload)
            finally:
                FORM.reset(reset)
        return super()._handle_payload(payload)

    def _send_common_headers(self) -> None:
        super()._send_common_headers()
        if self._new_session:
            self.send_header("Mcp-Session-Id", self._new_session)
            self._new_session = ""

    def start_form(self, payload: dict[str, Any]) -> None:
        self._streaming = True
        self.close_connection = True
        self.send_response(HTTPStatus.OK)
        self._send_common_headers()
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        self._send_sse_response(payload)

    def _send_sse_response(self, payload: JsonRpcPayload) -> None:
        if not self._streaming:
            super()._send_sse_response(payload)
            return
        data = json.dumps(payload, ensure_ascii=False)
        self.wfile.write(f"event: message\ndata: {data}\n\n".encode())
        self.wfile.flush()
