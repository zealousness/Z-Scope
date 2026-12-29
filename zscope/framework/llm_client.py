"""
Enhanced LLM client with model fallback support.
"""

from contextlib import contextmanager, nullcontext
from typing import Iterator
from ..common.scan_profile import measure
from ..common.io_timing import record_io_timing

import ast
from collections import deque
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
import errno
import hashlib
import random
import re
import json
import logging
import math
import os
import ssl
import statistics
import threading
import time
import shutil
import subprocess
import tempfile
from weakref import WeakKeyDictionary
from typing import (
    Any,
    Callable,
    Deque,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
    cast,
)

import requests

from ..common.cancellation import CancellationError, current_cancellation_token
from ..config.config import (
    LLMRouteSpec,
    llm_credential_fingerprint,
    minimum_optional_positive_seconds,
    pair_llm_endpoints,
)
from .conversation_recorder import (
    ConversationSession,
    complete_session_lifecycle,
    get_conversation_recorder,
)
from .cancellable_http import CancellableHTTPAdapter
from .llm_capacity import ModelWindow
from .chat_protocol import (
    ChatChunkDecoder,
    ChatProtocolError,
    ProviderContextError,
    validate_assistant_message,
)
from .context_window import (
    DEFAULT_CONTEXT_WINDOW,
    DEFAULT_MAX_TOKENS,
    ContextWindowExceeded,
    compact_tool_result,
    fit_context,
    validate_context_windows,
)
from .llm_usage import (
    LLMUsageAttribution,
    ScanTokenUsageLedger,
    TokenUsageReservation,
    ensure_scan_token_usage_ledger,
)

logger = logging.getLogger(__name__)


def _without_image_urls(messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Create a trace/counting projection without modifying the wire request."""
    safe = []
    for message in messages:
        content = message.get("content")
        if isinstance(content, list):
            parts = [
                (
                    {"type": "image_url", "image_url": "[image]"}
                    if isinstance(part, dict) and part.get("type") == "image_url"
                    else part
                )
                for part in content
            ]
            message = {**message, "content": parts}
        safe.append(message)
    return safe


@dataclass
class _BaseUrlState:
    url: str
    api_key: str = field(repr=False)
    slot_key: tuple[str, str]
    requests_started: Deque[float] = field(default_factory=deque)
    cooldown_until: float = 0.0


@dataclass
class _ModelRouteCapacityState:
    route_key: tuple[str, str, str]
    cooldown_until: float = 0.0
    hard_max_concurrent_requests: int = 0
    in_flight: int = 0
    rate_limit_per_minute: int = 0
    requests_started: Deque[float] = field(default_factory=deque)
    total_requests: int = 0
    overload_events: int = 0
    consecutive_failures: int = 0
    owners: Any = field(default_factory=WeakKeyDictionary)


@dataclass
class _BaseUrlHealthState:
    url: str
    cooldown_until: float = 0.0
    consecutive_all_down_events: int = 0


@dataclass
class _RouteState:
    route_key: tuple[str, str, str]
    slot_state: _BaseUrlState
    model: str
    priority: int
    context_window: Optional[int] = None
    supports_structured_output: Optional[bool] = None
    provider_rate_limit_per_minute: int = 0
    provider_max_concurrent_requests: int = 0
    model_rate_limit_per_minute: int = 0
    model_max_concurrent_requests: int = 0

    @property
    def url(self) -> str:
        return self.slot_state.url

    @property
    def api_key(self) -> str:
        return self.slot_state.api_key

    @property
    def slot_key(self) -> tuple[str, str]:
        return self.slot_state.slot_key


@dataclass
class _EndpointCapacityState:
    slot_key: tuple[str, str]
    cooldown_until: float = 0.0
    hard_max_concurrent_requests: int = 0
    max_concurrent_requests: int = 0
    in_flight: int = 0
    rate_limit_per_minute: int = 0
    requests_started: Deque[float] = field(default_factory=deque)
    total_requests: int = 0
    success_streak: int = 0
    overload_events: int = 0
    adaptive_limit: int = 0
    model_windows: Dict[tuple[str, str], ModelWindow] = field(default_factory=dict)
    model_routes: Dict[str, _ModelRouteCapacityState] = field(default_factory=dict)
    owners: Any = field(default_factory=WeakKeyDictionary)


@dataclass
class _GlobalCapacityState:
    owners: Any = field(default_factory=WeakKeyDictionary)
    hard_max_concurrent_requests: int = 0
    in_flight: int = 0


@dataclass
class _UsageTelemetryState:
    successful_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    estimated_calls: int = 0
    provider_reported_calls: int = 0
    successful_call_durations_seconds: List[float] = field(default_factory=list)


_ENDPOINT_CAPACITY_CONDITION = threading.Condition()
_ENDPOINT_CAPACITY_STATES: Dict[tuple[str, str], _EndpointCapacityState] = {}
_BASE_URL_HEALTH_STATES: Dict[str, _BaseUrlHealthState] = {}
_GLOBAL_CAPACITY_STATE = _GlobalCapacityState()


class _TransientHTTPError(RuntimeError):
    """A sanitized retryable provider response from either HTTP transport."""

    def __init__(self, status: int, summary: str) -> None:
        super().__init__(summary)
        self.status = status

    @classmethod
    def raise_if_transient(cls, status: int, summary: str) -> None:
        if status == 429 or status >= 500:
            raise cls(status, summary)


class ProviderParameterError(RuntimeError):
    """A redacted client error; only an explicitly smaller output limit may be retried."""

    def __init__(self, summary: str, body: str, status_code: int = 400):
        super().__init__(summary)
        self.status_code = status_code
        self.raw_body_lower = str(body or "").lower()
        self.schema_rejected = any(
            word in self.raw_body_lower for word in ("schema", "strict", "response_format")
        )
        self.category = (
            "400_max_tokens_exceeded"
            if "max_tokens" in summary
            else "400_schema_invalid" if "schema" in summary else "400_request_invalid"
        )
        match = re.search(
            r"(?:max_tokens.{0,45}?(?:at most|less than or equal to|<=|maximum(?: is| of)?|"
            r"upper (?:bound|limit)(?: is)?|must be (?:between|in) [\[(]?\d+[, -]+(?:and )?))"
            r"\s*[:=]?\s*(\d+)\b",
            body,
            re.I,
        )
        if match is None:
            match = re.search(
                r"(?:max_tokens.{0,60}?exceeds\s+(?:the\s+)?maximum allowed value\s*[:=]?\s*"
                r"|valid range of max_tokens is\s*\[\s*\d+\s*,\s*)(\d+)\b",
                body,
                re.I,
            )
        self.limit = int(match[1]) if match and self.category == "400_max_tokens_exceeded" else 0


def is_deterministic_llm_error(exc: BaseException) -> bool:
    """Return True for non-transient client/auth HTTP 4xx errors unlikely to self-heal."""
    if isinstance(exc, ProviderParameterError):
        return True
    text = str(exc or "")
    return any(
        marker in text
        for marker in ("HTTP 400:", "HTTP 401:", "HTTP 403:", "HTTP 404:", "HTTP 422:")
    )


def format_llm_error_label(exc: BaseException, max_chars: int = 300) -> str:
    """Return a concise, bounded error label preserving redacted exception summaries."""
    detail = str(exc or "").strip()
    label = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
    if len(label) > max_chars:
        return label[:max_chars] + "..."
    return label


class LLMClient:
    """
    OpenAI-compatible LLM client with model fallback support.
    """

    LOCAL_FD_EXHAUSTION_COOLDOWN_SECONDS = 2.0
    SESSION_POOL_MAXSIZE = 1
    DEFAULT_GLOBAL_MAX_INFLIGHT = 8
    AIMD_SUCCESS_THRESHOLD = 20
    AIMD_DECREASE_FACTOR = 0.5
    TRANSIENT_AUTH_RETRY_LIMIT = 1
    TRANSIENT_AUTH_RETRY_DELAY_SECONDS = 1.0

    def __init__(
        self,
        api_key: str = "",
        base_url: Union[str, Sequence[str]] = "https://api.openai.com/v1",
        models: List[str] | None = None,
        timeout: Optional[float] = 120.0,
        max_retries: int = 2,
        retry_until_available: bool = False,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        base_url_rate_limit_per_minute: Optional[int] = None,
        base_url_max_concurrent_requests: Optional[int] = None,
        global_max_concurrent_requests: int = DEFAULT_GLOBAL_MAX_INFLIGHT,
        supports_structured_output: bool = False,
        token_usage_ledger: Optional[ScanTokenUsageLedger] = None,
        llm_ref: str = "",
        context_window: int = DEFAULT_CONTEXT_WINDOW,
        model_context_windows: Optional[Mapping[str, int]] = None,
        adaptive_start: bool = False,
        quota_identity: Optional[str] = None,
        *,
        api_keys: Sequence[str] | None = None,
        endpoint_slots: Sequence[tuple[str, str]] | None = None,
        route_specs: Sequence[LLMRouteSpec] | None = None,
        model_rate_limits_per_minute: Optional[Mapping[str, int]] = None,
    ):
        """
        Initialize LLM client.

        Args:
            api_key: API key
            base_url: API base URL or ordered list of API base URLs
            models: List of model names in order of priority
            timeout: Request timeout in seconds
            max_retries: Retries per route
            retry_until_available: Keep retrying transient transport/provider
                failures after ``max_retries`` until the request succeeds or
                the scan is cancelled.
        """
        self.model_context_windows = validate_context_windows(
            context_window, {} if model_context_windows is None else model_context_windows
        )
        self.model_rate_limits_per_minute: Dict[str, int] = {
            str(name).strip(): int(limit)
            for name, limit in (model_rate_limits_per_minute or {}).items()
            if str(name).strip() and int(limit or 0) > 0
        }
        self.context_window = context_window
        self._closed = False
        self._owned_in_flight = 0
        self._request_threads: Dict[int, int] = {}
        self._explicit_route_specs: Optional[Tuple[LLMRouteSpec, ...]] = (
            tuple(route_specs) if route_specs else None
        )
        if self._explicit_route_specs is not None:
            slots = list(
                dict.fromkeys(
                    (spec.base_url.strip().rstrip("/"), spec.api_key)
                    for spec in self._explicit_route_specs
                )
            )
            if not slots:
                raise ValueError("route_specs must contain at least one route")
            derived_models = list(
                dict.fromkeys(spec.model for spec in self._explicit_route_specs if spec.model)
            )
            if models is None:
                models = derived_models
        else:
            if api_keys is not None and (api_key or endpoint_slots is not None):
                raise ValueError("Specify only one of api_key, api_keys or endpoint_slots")
            if endpoint_slots is not None and api_key:
                raise ValueError("Specify either api_key or endpoint_slots")
            if endpoint_slots is None:
                urls = [base_url] if isinstance(base_url, str) else list(base_url)
                slots = pair_llm_endpoints(urls, [api_key] if api_keys is None else api_keys)
            else:
                urls = [url for url, _key in endpoint_slots]
                keys = [key for _url, key in endpoint_slots]
                slots = pair_llm_endpoints(urls, keys)
        self.api_key = slots[0][1]
        self.adaptive_start = adaptive_start
        self._quota_namespace = quota_identity
        self._credentials = tuple(sorted({key for _url, key in slots if key}, key=len, reverse=True))
        self.base_urls = list(dict.fromkeys(url for url, _key in slots))
        self.base_url = self.base_urls[0]
        self.models = list(models) if models is not None else []
        self.timeout = float(timeout) if timeout is not None else None
        self.max_retries = max_retries
        self.retry_until_available = bool(retry_until_available)
        self.max_tokens = max_tokens
        self.supports_structured_output = bool(supports_structured_output)
        self.token_usage_ledger = token_usage_ledger
        self.llm_ref = str(llm_ref or "")
        self.base_url_rate_limit_per_minute = max(0, int(base_url_rate_limit_per_minute or 0))
        self.base_url_max_concurrent_requests = max(0, int(base_url_max_concurrent_requests or 0))
        configured_global_limit = int(global_max_concurrent_requests or 0)
        self.global_max_concurrent_requests = (
            configured_global_limit
            if configured_global_limit > 0
            else self.DEFAULT_GLOBAL_MAX_INFLIGHT
        )
        self.effective_max_concurrent_requests = self._strictest_positive_limit(
            self.base_url_max_concurrent_requests,
            self.global_max_concurrent_requests,
        )
        self._global_capacity_state = self._shared_global_capacity_state(
            self.global_max_concurrent_requests
        )
        self._session_pool_connections = max(1, len(self.base_urls))
        self._session_pool_maxsize = self.SESSION_POOL_MAXSIZE
        self._base_url_states = [
            _BaseUrlState(url, key, (url, llm_credential_fingerprint(key)))
            for url, key in slots
        ]
        self._slot_by_key: Dict[tuple[str, str], _BaseUrlState] = {
            slot.slot_key: slot for slot in self._base_url_states
        }
        slot_limits: Dict[tuple[str, str], tuple[int, int]] = {}
        if self._explicit_route_specs is not None:
            for spec in self._explicit_route_specs:
                url = spec.base_url.strip().rstrip("/")
                skey = (url, llm_credential_fingerprint(spec.api_key))
                prov_conc = max(
                    0,
                    int(
                        spec.provider_max_concurrent_requests
                        if spec.provider_max_concurrent_requests is not None
                        else self.base_url_max_concurrent_requests
                    ),
                )
                prov_rpm = max(
                    0,
                    int(
                        spec.provider_rate_limit_per_minute
                        if spec.provider_rate_limit_per_minute is not None
                        else self.base_url_rate_limit_per_minute
                    ),
                )
                eff_conc = self._strictest_positive_limit(
                    prov_conc,
                    self.global_max_concurrent_requests,
                )
                if skey not in slot_limits:
                    slot_limits[skey] = (eff_conc, prov_rpm)
                else:
                    prev_c, prev_r = slot_limits[skey]
                    slot_limits[skey] = (
                        self._strictest_positive_limit(prev_c, eff_conc),
                        self._strictest_positive_limit(prev_r, prov_rpm),
                    )
        self._endpoint_capacity_states = {
            slot.slot_key: self._shared_endpoint_capacity_state(
                slot.slot_key,
                slot_limits.get(
                    slot.slot_key,
                    (self.effective_max_concurrent_requests, self.base_url_rate_limit_per_minute),
                )[0],
                slot_limits.get(
                    slot.slot_key,
                    (self.effective_max_concurrent_requests, self.base_url_rate_limit_per_minute),
                )[1],
            )
            for slot in self._base_url_states
        }
        self._route_states: List[_RouteState] = []
        self._route_models_snapshot: Tuple[str, ...] = ()
        self._route_capacity_states: Dict[tuple[str, str, str], _ModelRouteCapacityState] = {}
        self._build_route_states()
        self._base_url_condition = _ENDPOINT_CAPACITY_CONDITION
        self._last_concurrency_wait_log_at = 0.0
        self._last_rate_wait_log_at = 0.0
        self._session_headers = {"Content-Type": "application/json"}
        self._transport = os.environ.get("Z_SCOPE_LLM_TRANSPORT", "requests").strip().lower()
        self._curl_bin = os.environ.get("Z_SCOPE_CURL_BIN", "").strip()
        self._thread_local = threading.local()
        self._sessions_lock = threading.Lock()
        self._sessions: Set[requests.Session] = set()
        self._usage_lock = threading.Lock()
        self._tool_schema_lock = threading.Lock()
        self._portable_tool_schema_only = False
        self._unsupported_optional_params: Dict[tuple[str, str], Set[str]] = {}
        self._usage_telemetry = _UsageTelemetryState()
        self.session = self._new_session()
        self._thread_local.session = self.session

    @staticmethod
    def _strictest_positive_limit(*limits: int) -> int:
        positive = [int(limit) for limit in limits if int(limit or 0) > 0]
        return min(positive) if positive else 0

    def _shared_global_capacity_state(self, max_concurrent_requests: int) -> _GlobalCapacityState:
        with _ENDPOINT_CAPACITY_CONDITION:
            state = _GLOBAL_CAPACITY_STATE
            state.owners[self] = max_concurrent_requests
            state.hard_max_concurrent_requests = self._strictest_positive_limit(
                *state.owners.values()
            )
            return state

    @classmethod
    def _recompute_endpoint_capacity(cls, state: _EndpointCapacityState) -> None:
        values = list(state.owners.values())
        state.hard_max_concurrent_requests = cls._strictest_positive_limit(*(v[0] for v in values))
        state.rate_limit_per_minute = cls._strictest_positive_limit(*(v[1] for v in values))
        state.max_concurrent_requests = cls._strictest_positive_limit(
            state.hard_max_concurrent_requests, state.adaptive_limit
        )

    def _shared_endpoint_capacity_state(
        self,
        slot_key: tuple[str, str],
        max_concurrent_requests: int,
        rate_limit_per_minute: int = 0,
    ) -> _EndpointCapacityState:
        with _ENDPOINT_CAPACITY_CONDITION:
            now = time.monotonic()
            for key, old in list(_ENDPOINT_CAPACITY_STATES.items()):
                self._prune_endpoint_requests(old, now)
                if not old.owners and not old.in_flight and not old.requests_started and old.cooldown_until <= now:
                    del _ENDPOINT_CAPACITY_STATES[key]
            url = slot_key[0]
            if not any(existing_key[0] == url for existing_key in _ENDPOINT_CAPACITY_STATES):
                _BASE_URL_HEALTH_STATES.pop(url, None)
            state = _ENDPOINT_CAPACITY_STATES.setdefault(slot_key, _EndpointCapacityState(slot_key))
            state.owners[self] = (max_concurrent_requests, rate_limit_per_minute)
            self._recompute_endpoint_capacity(state)
            _BASE_URL_HEALTH_STATES.setdefault(url, _BaseUrlHealthState(url))
            _ENDPOINT_CAPACITY_CONDITION.notify_all()
            return state

    @classmethod
    def _recompute_route_capacity(cls, state: _ModelRouteCapacityState) -> None:
        values = list(state.owners.values())
        state.hard_max_concurrent_requests = cls._strictest_positive_limit(*(v[0] for v in values))
        state.rate_limit_per_minute = cls._strictest_positive_limit(*(v[1] for v in values))

    def _shared_route_capacity_state(
        self,
        endpoint: _EndpointCapacityState,
        model: str,
        max_concurrent_requests: int = 0,
        rate_limit_per_minute: int = 0,
    ) -> _ModelRouteCapacityState:
        with _ENDPOINT_CAPACITY_CONDITION:
            route_key = (endpoint.slot_key[0], endpoint.slot_key[1], model)
            state = endpoint.model_routes.setdefault(
                model, _ModelRouteCapacityState(route_key=route_key)
            )
            state.owners[self] = (max_concurrent_requests, rate_limit_per_minute)
            self._recompute_route_capacity(state)
            _ENDPOINT_CAPACITY_CONDITION.notify_all()
            return state

    def _build_route_states(self) -> None:
        routes: List[_RouteState] = []
        route_caps: Dict[tuple[str, str, str], _ModelRouteCapacityState] = {}
        if self._explicit_route_specs is not None:
            for priority, spec in enumerate(self._explicit_route_specs):
                url = spec.base_url.strip().rstrip("/")
                slot_key = (url, llm_credential_fingerprint(spec.api_key))
                slot_state = self._slot_by_key[slot_key]
                endpoint = self._endpoint_capacity_states[slot_key]
                model_rpm = max(
                    0,
                    int(
                        spec.model_rate_limit_per_minute
                        if spec.model_rate_limit_per_minute is not None
                        else self.model_rate_limits_per_minute.get(spec.model, 0)
                    ),
                )
                model_conc = max(0, int(spec.model_max_concurrent_requests or 0))
                prov_rpm = max(
                    0,
                    int(
                        spec.provider_rate_limit_per_minute
                        if spec.provider_rate_limit_per_minute is not None
                        else self.base_url_rate_limit_per_minute
                    ),
                )
                prov_conc = max(
                    0,
                    int(
                        spec.provider_max_concurrent_requests
                        if spec.provider_max_concurrent_requests is not None
                        else self.base_url_max_concurrent_requests
                    ),
                )
                struct_out = (
                    bool(spec.supports_structured_output)
                    if spec.supports_structured_output is not None
                    else None
                )
                rstate = _RouteState(
                    route_key=(slot_key[0], slot_key[1], spec.model),
                    slot_state=slot_state,
                    model=spec.model,
                    priority=priority,
                    context_window=spec.context_window,
                    supports_structured_output=struct_out,
                    provider_rate_limit_per_minute=prov_rpm,
                    provider_max_concurrent_requests=prov_conc,
                    model_rate_limit_per_minute=model_rpm,
                    model_max_concurrent_requests=model_conc,
                )
                routes.append(rstate)
                route_caps[rstate.route_key] = self._shared_route_capacity_state(
                    endpoint,
                    spec.model,
                    max_concurrent_requests=model_conc,
                    rate_limit_per_minute=model_rpm,
                )
        else:
            priority = 0
            for model_name in self.models:
                model_rpm = max(0, int(self.model_rate_limits_per_minute.get(model_name, 0)))
                for slot_state in self._base_url_states:
                    endpoint = self._endpoint_capacity_states[slot_state.slot_key]
                    rstate = _RouteState(
                        route_key=(slot_state.slot_key[0], slot_state.slot_key[1], model_name),
                        slot_state=slot_state,
                        model=model_name,
                        priority=priority,
                        context_window=None,
                        supports_structured_output=None,
                        provider_rate_limit_per_minute=self.base_url_rate_limit_per_minute,
                        provider_max_concurrent_requests=self.base_url_max_concurrent_requests,
                        model_rate_limit_per_minute=model_rpm,
                        model_max_concurrent_requests=0,
                    )
                    priority += 1
                    routes.append(rstate)
                    route_caps[rstate.route_key] = self._shared_route_capacity_state(
                        endpoint,
                        model_name,
                        max_concurrent_requests=0,
                        rate_limit_per_minute=model_rpm,
                    )
        self._route_states = routes
        self._route_capacity_states = route_caps
        self._route_models_snapshot = tuple(self.models)

    def _ensure_routes_synced(self) -> List[_RouteState]:
        if self._explicit_route_specs is None and tuple(self.models) != self._route_models_snapshot:
            self._build_route_states()
        return self._route_states

    def _route_context_window(self, route: _RouteState) -> int:
        if route.model in self.model_context_windows:
            return self.model_context_windows[route.model]
        if route.context_window is not None:
            return route.context_window
        return self.context_window

    def total_endpoint_capacity(self) -> int:
        """Aggregate in-flight capacity across all configured (base_url, api_key) slots."""
        with self._base_url_condition:
            total = 0
            for slot in self._base_url_states:
                state = self._endpoint_capacity_states[slot.slot_key]
                slot_cap = (
                    state.hard_max_concurrent_requests
                    or self.effective_max_concurrent_requests
                    or self.global_max_concurrent_requests
                )
                total += max(1, int(slot_cap))
            global_cap = (
                self._global_capacity_state.hard_max_concurrent_requests
                or self.global_max_concurrent_requests
            )
            return max(1, min(total, int(global_cap)) if global_cap > 0 else total)

    def endpoint_capacity_snapshot(self) -> Dict[str, Dict[str, int]]:
        """Return per-slot telemetry using URLs and, when needed, slot numbers."""
        with self._base_url_condition:
            routes = self._ensure_routes_synced()
            result = {}
            for number, slot in enumerate(self._base_url_states, start=1):
                state = self._endpoint_capacity_states[slot.slot_key]
                label = slot.url
                if sum(other.url == slot.url for other in self._base_url_states) > 1:
                    label = f"{label}#slot={number}"
                limit = state.max_concurrent_requests
                slot_models = [r.model for r in routes if r.slot_key == slot.slot_key]
                if not slot_models and self.models:
                    slot_models = [self.models[0]]
                if self.adaptive_start and slot_models:
                    model_sum = sum(self._window(state, m).limit for m in dict.fromkeys(slot_models))
                    limit = min(limit, model_sum) if limit > 0 else model_sum
                result[label] = {
                    "hard_max_concurrent_requests": state.hard_max_concurrent_requests,
                    "max_concurrent_requests": limit,
                    "in_flight": state.in_flight,
                    "rate_limit_per_minute": state.rate_limit_per_minute,
                    "recent_requests": len(state.requests_started),
                    "total_requests": state.total_requests,
                    "overload_events": state.overload_events,
                }
            return result

    def route_capacity_snapshot(self) -> List[Dict[str, Any]]:
        """Return per-(base_url, slot, model) routing, RPM, and two-level cooldown telemetry."""
        now = time.monotonic()
        with self._base_url_condition:
            routes = self._ensure_routes_synced()
            slot_numbers = {
                slot.slot_key: idx for idx, slot in enumerate(self._base_url_states, start=1)
            }
            rows: List[Dict[str, Any]] = []
            for route in routes:
                endpoint = self._endpoint_capacity_states[route.slot_key]
                rcap = self._route_capacity_states[route.route_key]
                self._prune_route_requests(rcap, now)
                self._prune_endpoint_requests(endpoint, now)
                url_health = _BASE_URL_HEALTH_STATES.get(route.url)
                rows.append(
                    {
                        "base_url": route.url,
                        "slot": slot_numbers.get(route.slot_key, 1),
                        "model": route.model,
                        "in_flight": rcap.in_flight,
                        "rate_limit_per_minute": rcap.rate_limit_per_minute,
                        "recent_requests": len(rcap.requests_started),
                        "total_requests": rcap.total_requests,
                        "overload_events": rcap.overload_events,
                        "route_cooldown_remaining_s": max(0.0, round(rcap.cooldown_until - now, 3)),
                        "slot_cooldown_remaining_s": max(
                            0.0, round(self._cooldown_until(route.slot_state) - now, 3)
                        ),
                        "base_url_cooldown_remaining_s": max(
                            0.0,
                            round((url_health.cooldown_until if url_health else 0.0) - now, 3),
                        ),
                    }
                )
            return rows

    def global_capacity_snapshot(self) -> Dict[str, int]:
        """Return the process-wide capacity shared by all configured endpoints."""
        with self._base_url_condition:
            return {
                "hard_max_concurrent_requests": (
                    self._global_capacity_state.hard_max_concurrent_requests
                ),
                "in_flight": self._global_capacity_state.in_flight,
            }

    def usage_snapshot(self) -> Dict[str, Union[int, float]]:
        """Return response-boundary usage that survives caller cancellation.

        Usage is committed as soon as a successful provider response has been
        assembled.  It is deliberately owned by the shared client rather than
        an entry result, so abandoning or replacing that result cannot erase
        tokens already consumed by the scan.
        """
        with self._usage_lock:
            usage = self._usage_telemetry
            successful_calls = usage.successful_calls
            durations = sorted(usage.successful_call_durations_seconds)
            p95_index = max(0, (95 * len(durations) + 99) // 100 - 1) if durations else 0
            duration_total = sum(durations)
            return {
                "successful_calls": successful_calls,
                "prompt_tokens": usage.prompt_tokens,
                "completion_tokens": usage.completion_tokens,
                "total_tokens": usage.total_tokens,
                "estimated_calls": usage.estimated_calls,
                "provider_reported_calls": usage.provider_reported_calls,
                "provider_usage_coverage": (
                    usage.provider_reported_calls / successful_calls if successful_calls else 0.0
                ),
                "successful_call_wall_seconds_total": duration_total,
                "successful_call_wall_seconds_mean": (
                    duration_total / len(durations) if durations else 0.0
                ),
                "successful_call_wall_seconds_p50": (
                    statistics.median(durations) if durations else 0.0
                ),
                "successful_call_wall_seconds_p95": (durations[p95_index] if durations else 0.0),
                "successful_call_wall_seconds_max": max(durations, default=0.0),
            }

    @staticmethod
    def _usage_value(value: Any, fallback: int = 0) -> int:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return max(0, int(fallback))
        return max(0, int(value))

    @classmethod
    def _estimate_request_prompt_tokens(
        cls,
        messages: List[Dict[str, Any]],
        *,
        tools: Optional[List[Dict[str, Any]]],
        response_format: Optional[Dict[str, Any]],
    ) -> int:
        """Heuristic for projection/estimated usage, never proof of overflow.

        Count the full wire payload (including schemas), but do not equate UTF-8
        bytes with tokens. Unknown compatible endpoints have unknown tokenizers;
        only their actual context rejection authorizes an enforced retry limit.
        """

        # Include complete wire messages: tool-call IDs/names and structured
        # content also consume context, not just text and argument strings.
        rendered_messages = json.dumps(_without_image_urls(messages), ensure_ascii=False, separators=(",", ":"))
        estimate = cls.estimate_tokens([{"content": rendered_messages}])
        protocol_payload: Dict[str, Any] = {}
        if tools:
            protocol_payload["tools"] = tools
        if response_format:
            protocol_payload["response_format"] = response_format
        if protocol_payload:
            rendered = json.dumps(protocol_payload, ensure_ascii=False, separators=(",", ":"))
            estimate += cls.estimate_tokens([{"content": rendered}])
        # Provider chat templates add role and message framing that is absent
        # from the content-only estimator.
        estimate += 8 * max(1, len(messages))
        return max(1, estimate)

    def _reserve_scan_usage(
        self,
        messages: List[Dict[str, Any]],
        *,
        tools: Optional[List[Dict[str, Any]]],
        response_format: Optional[Dict[str, Any]],
        max_completion_tokens: int,
        model: str,
        trace_agent: Optional[str],
        trace_label: Optional[str],
        usage_attribution: Optional[Mapping[str, Any]],
    ) -> Optional[TokenUsageReservation]:
        manager = self.token_usage_ledger
        if manager is None:
            return None
        attribution = LLMUsageAttribution.from_trace(
            trace_agent=trace_agent,
            trace_label=trace_label,
            llm_ref=self.llm_ref,
            explicit=usage_attribution,
        )
        return manager.reserve(
            self._estimate_request_prompt_tokens(
                messages,
                tools=tools,
                response_format=response_format,
            ),
            max_completion_tokens,
            attribution=attribution,
            model=model,
        )

    def _settle_scan_usage(
        self,
        reservation: Optional[TokenUsageReservation],
        usage: Mapping[str, Any],
        *,
        finish_reason: str = "",
        retry: bool = False,
        repair: bool = False,
        tool_call_count: int = 0,
        new_fact_count: int = 0,
        duration_ms: int = 0,
        attempt: int = 1,
    ) -> Optional[Dict[str, Any]]:
        manager = self.token_usage_ledger
        if manager is None or reservation is None:
            return None
        prompt = self._usage_value(usage.get("prompt_tokens"))
        completion = self._usage_value(usage.get("completion_tokens"))
        total = self._usage_value(usage.get("total_tokens"), prompt + completion)
        event = manager.settle(
            reservation,
            prompt_tokens=prompt,
            completion_tokens=completion,
            total_tokens=total,
            provider_reported=not bool(usage.get("estimated", True)),
            finish_reason=finish_reason,
            cached_prompt_tokens=self._usage_value(usage.get("cached_prompt_tokens")),
            reasoning_tokens=self._usage_value(usage.get("reasoning_tokens")),
            retry=retry,
            repair=repair,
            tool_call_count=tool_call_count,
            new_fact_count=new_fact_count,
            duration_ms=duration_ms,
            attempt=attempt,
        )
        return event.to_dict()

    @classmethod
    def _normalized_provider_usage(
        cls,
        value: Any,
        *,
        estimated_prompt_tokens: int = 0,
        estimated_completion_tokens: int = 0,
    ) -> Dict[str, Any]:
        """Normalize OpenAI-compatible usage variants without retaining content."""

        if not isinstance(value, Mapping):
            return {}

        def first_number(*values: Any) -> Optional[int]:
            for candidate in values:
                if isinstance(candidate, bool) or not isinstance(candidate, (int, float)):
                    continue
                if isinstance(candidate, float) and not math.isfinite(candidate):
                    continue
                return max(0, int(candidate))
            return None

        prompt_details = value.get("prompt_tokens_details")
        if not isinstance(prompt_details, Mapping):
            prompt_details = value.get("input_tokens_details")
        if not isinstance(prompt_details, Mapping):
            prompt_details = {}
        completion_details = value.get("completion_tokens_details")
        if not isinstance(completion_details, Mapping):
            completion_details = value.get("output_tokens_details")
        if not isinstance(completion_details, Mapping):
            completion_details = {}

        prompt = first_number(value.get("prompt_tokens"), value.get("input_tokens"))
        completion = first_number(
            value.get("completion_tokens"),
            value.get("output_tokens"),
        )
        total = first_number(value.get("total_tokens"))
        if prompt is None and completion is None and total is None:
            return {}
        estimated = prompt is None or completion is None
        prompt = estimated_prompt_tokens if prompt is None else prompt
        completion = estimated_completion_tokens if completion is None else completion
        total = max(prompt + completion, total or 0)
        return {
            "prompt_tokens": prompt,
            "completion_tokens": completion,
            "total_tokens": total,
            "cached_prompt_tokens": first_number(
                value.get("cached_prompt_tokens"),
                prompt_details.get("cached_tokens"),
            )
            or 0,
            "reasoning_tokens": first_number(
                value.get("reasoning_tokens"),
                completion_details.get("reasoning_tokens"),
            )
            or 0,
            "estimated": estimated,
        }

    @staticmethod
    def _usage_call_flags(
        *,
        attempt: int,
        trace_label: Optional[str],
        usage_attribution: Optional[Mapping[str, Any]],
    ) -> tuple[bool, bool, int]:
        explicit = usage_attribution or {}
        label = str(trace_label or "").lower()
        call_kind = str(explicit.get("call_kind") or "").lower()
        retry = bool(explicit.get("retry")) or attempt > 1 or "retry" in label
        repair = bool(explicit.get("repair")) or any(
            marker in f"{label} {call_kind}"
            for marker in ("repair", "json_retry", "structured_retry")
        )
        raw_new_facts = explicit.get("new_fact_count", 0)
        if not raw_new_facts:
            match = re.search(r"(?:^|[;\s])new_fact_count\s*=\s*(\d+)", label)
            if match:
                raw_new_facts = int(match.group(1))
        new_fact_count = (
            max(0, int(raw_new_facts))
            if isinstance(raw_new_facts, (int, float)) and not isinstance(raw_new_facts, bool)
            else 0
        )
        return retry, repair, new_fact_count

    def _record_successful_usage(
        self,
        usage: Dict[str, Any],
        *,
        duration_seconds: Optional[float] = None,
    ) -> None:
        def _token_count(value: Any, fallback: int = 0) -> int:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return fallback
            return max(0, int(value))

        prompt_tokens = _token_count(usage.get("prompt_tokens"))
        completion_tokens = _token_count(usage.get("completion_tokens"))
        total_tokens = _token_count(
            usage.get("total_tokens"),
            prompt_tokens + completion_tokens,
        )
        estimated = bool(usage.get("estimated", True))
        with self._usage_lock:
            telemetry = self._usage_telemetry
            telemetry.successful_calls += 1
            telemetry.prompt_tokens += prompt_tokens
            telemetry.completion_tokens += completion_tokens
            telemetry.total_tokens += total_tokens
            if estimated:
                telemetry.estimated_calls += 1
            else:
                telemetry.provider_reported_calls += 1
            if duration_seconds is not None:
                telemetry.successful_call_durations_seconds.append(
                    max(0.0, float(duration_seconds))
                )

    def _has_successful_call(self) -> bool:
        """Return whether this configured client has already authenticated successfully."""

        with self._usage_lock:
            return self._usage_telemetry.successful_calls > 0

    def _new_session(self) -> requests.Session:
        session = requests.Session()
        session.headers.update(self._session_headers)
        adapter = CancellableHTTPAdapter(
            pool_connections=self._session_pool_connections,
            pool_maxsize=self._session_pool_maxsize,
            max_retries=0,
        )
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        with self._sessions_lock:
            self._sessions.add(session)
        return session

    @classmethod
    def from_profile(
        cls,
        config: Any,
        profile: str,
        *,
        adaptive_start: Optional[bool] = None,
        timeout: Optional[float] = None,
        global_max_concurrent_requests: Optional[int] = None,
        use_request_deadline: bool = False,
    ) -> "LLMClient":
        """Construct a metered client for a declared project profile."""
        llm_cfg = config.llms.get(profile)
        if llm_cfg is None:
            raise ValueError(f"undeclared LLM profile: {profile}")
        effective_timeout = (
            timeout
            if timeout is not None
            else (
                minimum_optional_positive_seconds(
                    llm_cfg.timeout,
                    getattr(getattr(config, "analysis", None), "request_deadline_seconds", None),
                )
                if use_request_deadline
                else llm_cfg.timeout
            )
        )
        if global_max_concurrent_requests is not None:
            effective_global = int(global_max_concurrent_requests)
        else:
            configured = int(
                getattr(getattr(config, "concurrency", None), "llm_max_inflight", 4) or 4
            )
            v3_model = getattr(config, "user_config_v3", None)
            explicit_fields: frozenset[str] = (
                getattr(v3_model, "explicit_fields", frozenset()) if v3_model else frozenset()
            )
            has_max_workers = (
                bool(getattr(getattr(v3_model, "execution", None), "max_workers", None))
                if v3_model
                else False
            )
            if (
                not getattr(config, "adaptive_spec", None)
                and "concurrency.llm_max_inflight" not in explicit_fields
                and not has_max_workers
                and hasattr(llm_cfg, "total_slot_capacity")
            ):
                effective_global = max(
                    configured,
                    min(64, int(llm_cfg.total_slot_capacity(default_per_slot=16))),
                )
            else:
                effective_global = configured
        effective_adaptive = (
            bool(adaptive_start)
            if adaptive_start is not None
            else (
                bool(getattr(config, "adaptive_spec", None))
                or len(getattr(llm_cfg, "endpoint_slots", ()) or ()) > 1
                or len(getattr(llm_cfg, "models", ()) or ()) > 1
            )
        )
        route_specs = getattr(llm_cfg, "route_specs", None) or None
        return cls(
            endpoint_slots=None if route_specs else llm_cfg.endpoint_slots,
            route_specs=route_specs,
            models=llm_cfg.models,
            timeout=effective_timeout,
            max_retries=llm_cfg.max_retries,
            retry_until_available=getattr(llm_cfg, "retry_until_available", False),
            max_tokens=llm_cfg.max_tokens,
            context_window=llm_cfg.context_window,
            model_context_windows=llm_cfg.model_context_windows,
            model_rate_limits_per_minute=getattr(llm_cfg, "model_rate_limits_per_minute", None),
            global_max_concurrent_requests=effective_global,
            supports_structured_output=getattr(llm_cfg, "supports_structured_output", False),
            token_usage_ledger=ensure_scan_token_usage_ledger(config),
            llm_ref=profile,
            adaptive_start=effective_adaptive,
            base_url_rate_limit_per_minute=llm_cfg.base_url_rate_limit_per_minute,
            base_url_max_concurrent_requests=llm_cfg.base_url_max_concurrent_requests,
        )

    def _session_for_thread(self) -> requests.Session:
        with self._base_url_condition:
            if self._closed and not self._request_threads.get(threading.get_ident()):
                raise RuntimeError("LLM client is closed")
            session = getattr(self._thread_local, "session", None)
            if session is None:
                session = self._new_session()
                self._thread_local.session = session
            return cast(requests.Session, session)

    def close_thread_session(self) -> None:
        """Close this client's HTTP session for the current thread."""
        session = getattr(self._thread_local, "session", None)
        if session is None:
            return
        try:
            session.close()
        finally:
            with self._sessions_lock:
                self._sessions.discard(session)
            try:
                delattr(self._thread_local, "session")
            except AttributeError:
                pass

    def close(self) -> None:
        """Stop admission; active requests retain sessions until they release."""
        with self._base_url_condition:
            if self._closed:
                return
            self._closed = True
            self._global_capacity_state.owners.pop(self, None)
            self._global_capacity_state.hard_max_concurrent_requests = (
                self._strictest_positive_limit(*self._global_capacity_state.owners.values())
            )
            for endpoint in self._endpoint_capacity_states.values():
                endpoint.owners.pop(self, None)
                self._recompute_endpoint_capacity(endpoint)
                for route_cap in endpoint.model_routes.values():
                    route_cap.owners.pop(self, None)
                    self._recompute_route_capacity(route_cap)
            self._base_url_condition.notify_all()
            if self._owned_in_flight:
                return
        self._close_sessions()

    def _close_sessions(self) -> None:
        """Called only after admission stopped and this owner's requests drained."""
        with self._sessions_lock:
            sessions = list(self._sessions)
            self._sessions.clear()
        for session in sessions:
            try:
                session.close()
            except Exception:
                logger.debug("Failed to close LLM HTTP session", exc_info=True)
        try:
            delattr(self._thread_local, "session")
        except AttributeError:
            pass

    @staticmethod
    def _chat_completion_url(base_url: str) -> str:
        if "/chat/completions" in base_url:
            return base_url
        return f"{base_url}/chat/completions"

    @contextmanager
    def _measure_wait(self, kind: str) -> Iterator[None]:
        ledger = self.token_usage_ledger
        started = time.monotonic()
        waiting = kind != "semaphore_wait"
        try:
            with (
                measure("waiting_on_cooldown_or_backoff", ledger.profile)
                if waiting and ledger is not None
                else nullcontext()
            ):
                yield
        finally:
            elapsed = time.monotonic() - started
            record_io_timing(
                {
                    "semaphore_wait": "llm_semaphore_wait_s",
                    "cooldown_wait": "llm_cooldown_wait_s",
                    "backoff_sleep": "llm_backoff_wait_s",
                }[kind],
                elapsed,
                getattr(ledger, "profile", None),
            )
            if ledger is not None:
                ledger.record_wait(kind, elapsed)

    def _redact_credentials(self, text: str) -> str:
        for key in self._credentials:
            text = text.replace(key, "[redacted]")
        return text

    def _endpoint_ceiling(self, endpoint: _EndpointCapacityState) -> int:
        return endpoint.hard_max_concurrent_requests or self.effective_max_concurrent_requests

    def _window(self, endpoint: _EndpointCapacityState, model: str) -> ModelWindow:
        url, quota = endpoint.slot_key
        if self._quota_namespace:
            quota = hashlib.sha256(f"{quota}:{self._quota_namespace}".encode()).hexdigest()
        key = (model, quota)
        if key not in endpoint.model_windows:
            endpoint.model_windows[key] = ModelWindow(url, model, quota, self._endpoint_ceiling(endpoint))
        return endpoint.model_windows[key]

    def _endpoint_weight(self, slot_key: tuple[str, str], model: str) -> float:
        state = self._endpoint_capacity_states[slot_key]
        rate = self._window(state, model).rate
        if not rate and not state.requests_started and not state.in_flight:
            return 0.0
        speed = rate or 1.0
        quota = state.rate_limit_per_minute
        remaining = (quota - len(state.requests_started)) / quota if quota else 1.0
        return (1 + state.in_flight + len(state.requests_started)) / max(1e-9, speed * remaining)

    def _model_capacity_available(self, endpoint: _EndpointCapacityState, model: str) -> bool:
        if not self._has_concurrent_capacity(endpoint):
            return False
        if not self.adaptive_start:
            return True
        window = self._window(endpoint, model)
        return window.in_flight < window.limit

    @staticmethod
    def _prune_route_requests(state: _ModelRouteCapacityState, now: float) -> None:
        while state.requests_started and now - state.requests_started[0] >= 60.0:
            state.requests_started.popleft()

    @staticmethod
    def _route_has_minute_capacity(state: _ModelRouteCapacityState) -> bool:
        if state.rate_limit_per_minute <= 0:
            return True
        return len(state.requests_started) < state.rate_limit_per_minute

    @staticmethod
    def _route_has_concurrent_capacity(state: _ModelRouteCapacityState) -> bool:
        if state.hard_max_concurrent_requests <= 0:
            return True
        return state.in_flight < state.hard_max_concurrent_requests

    def _base_url_cooldown_until(self, url: str) -> float:
        health = _BASE_URL_HEALTH_STATES.get(url)
        return health.cooldown_until if health is not None else 0.0

    def _route_cooldown_until(self, route: _RouteState) -> float:
        rcap = self._route_capacity_states[route.route_key]
        return max(
            rcap.cooldown_until,
            self._cooldown_until(route.slot_state),
            self._base_url_cooldown_until(route.url),
        )

    def _route_rpm_ratio(self, route: _RouteState) -> float:
        endpoint = self._endpoint_capacity_states[route.slot_key]
        rcap = self._route_capacity_states[route.route_key]
        slot_ratio = (
            len(endpoint.requests_started) / endpoint.rate_limit_per_minute
            if endpoint.rate_limit_per_minute > 0
            else 0.0
        )
        model_ratio = (
            len(rcap.requests_started) / rcap.rate_limit_per_minute
            if rcap.rate_limit_per_minute > 0
            else 0.0
        )
        return max(slot_ratio, model_ratio)

    def _route_weight(self, route: _RouteState) -> float:
        endpoint = self._endpoint_capacity_states[route.slot_key]
        rcap = self._route_capacity_states[route.route_key]
        rate = self._window(endpoint, route.model).rate
        if (
            not rate
            and not rcap.requests_started
            and not rcap.in_flight
            and not endpoint.in_flight
        ):
            return 0.0
        speed = rate or 1.0
        remaining = 1.0
        if endpoint.rate_limit_per_minute > 0:
            remaining = min(
                remaining,
                max(
                    0.0,
                    (endpoint.rate_limit_per_minute - len(endpoint.requests_started))
                    / endpoint.rate_limit_per_minute,
                ),
            )
        if rcap.rate_limit_per_minute > 0:
            remaining = min(
                remaining,
                max(
                    0.0,
                    (rcap.rate_limit_per_minute - len(rcap.requests_started))
                    / rcap.rate_limit_per_minute,
                ),
            )
        return (1 + rcap.in_flight + endpoint.in_flight + len(rcap.requests_started)) / max(
            1e-9, speed * max(1e-6, remaining)
        )

    def _route_next_available_at(self, route: _RouteState, now: float) -> float:
        endpoint = self._endpoint_capacity_states[route.slot_key]
        rcap = self._route_capacity_states[route.route_key]
        available_at = max(self._route_cooldown_until(route), now)
        if (
            endpoint.rate_limit_per_minute > 0
            and len(endpoint.requests_started) >= endpoint.rate_limit_per_minute
        ):
            available_at = max(available_at, endpoint.requests_started[0] + 60.0)
        if (
            rcap.rate_limit_per_minute > 0
            and len(rcap.requests_started) >= rcap.rate_limit_per_minute
        ):
            available_at = max(available_at, rcap.requests_started[0] + 60.0)
        if not self._route_has_concurrent_capacity(rcap) or not self._model_capacity_available(
            endpoint, route.model
        ):
            available_at = max(available_at, now + 0.5)
        if not self._has_global_concurrent_capacity():
            available_at = max(available_at, now + 0.5)
        return available_at

    def _select_route(
        self,
        *,
        excluded_routes: Set[tuple[str, str, str]],
        excluded_slots: Set[tuple[str, str]],
        preferred_route_key: Optional[tuple[str, str, str]] = None,
    ) -> Optional[_RouteState]:
        while True:
            token = current_cancellation_token()
            if token is not None:
                token.raise_if_cancelled()
            now = time.monotonic()
            with self._base_url_condition:
                if self._closed:
                    raise RuntimeError("LLM client is closed")
                routes = self._ensure_routes_synced()
                active_routes = [
                    route
                    for route in routes
                    if route.route_key not in excluded_routes
                    and route.slot_key not in excluded_slots
                ]
                if not active_routes:
                    return None
                for slot in self._base_url_states:
                    self._prune_recent_requests(slot, now)
                    self._prune_endpoint_requests(self._endpoint_capacity_states[slot.slot_key], now)
                for route in active_routes:
                    self._prune_route_requests(self._route_capacity_states[route.route_key], now)

                has_global_capacity = self._has_global_concurrent_capacity()
                candidates = [
                    route
                    for route in active_routes
                    if (
                        has_global_capacity
                        and self._route_cooldown_until(route) <= now
                        and self._has_minute_capacity(
                            self._endpoint_capacity_states[route.slot_key]
                        )
                        and self._route_has_minute_capacity(
                            self._route_capacity_states[route.route_key]
                        )
                        and self._route_has_concurrent_capacity(
                            self._route_capacity_states[route.route_key]
                        )
                        and self._model_capacity_available(
                            self._endpoint_capacity_states[route.slot_key], route.model
                        )
                    )
                ]
                if candidates:
                    selected = min(
                        candidates,
                        key=lambda route: (
                            0
                            if (
                                preferred_route_key is not None
                                and route.route_key == preferred_route_key
                            )
                            else 1,
                            self._route_weight(route) if self.adaptive_start else 0.0,
                            self._route_capacity_states[route.route_key].in_flight,
                            self._endpoint_capacity_states[route.slot_key].in_flight,
                            self._route_rpm_ratio(route),
                            len(self._endpoint_capacity_states[route.slot_key].requests_started),
                            route.priority,
                        ),
                    )
                    selected.slot_state.requests_started.append(now)
                    endpoint = self._endpoint_capacity_states[selected.slot_key]
                    endpoint.requests_started.append(now)
                    endpoint.total_requests += 1
                    rcap = self._route_capacity_states[selected.route_key]
                    rcap.requests_started.append(now)
                    rcap.total_requests += 1
                    rcap.in_flight += 1
                    if self.adaptive_start:
                        self._window(endpoint, selected.model).in_flight += 1
                    endpoint.in_flight += 1
                    self._global_capacity_state.in_flight += 1
                    self._owned_in_flight += 1
                    thread = threading.get_ident()
                    self._request_threads[thread] = self._request_threads.get(thread, 0) + 1
                    return selected

                blocked_by_concurrency_only = (
                    not has_global_capacity
                    and any(
                        self._route_cooldown_until(route) <= now
                        and self._has_minute_capacity(
                            self._endpoint_capacity_states[route.slot_key]
                        )
                        and self._route_has_minute_capacity(
                            self._route_capacity_states[route.route_key]
                        )
                        for route in active_routes
                    )
                ) or any(
                    self._route_cooldown_until(route) <= now
                    and self._has_minute_capacity(self._endpoint_capacity_states[route.slot_key])
                    and self._route_has_minute_capacity(
                        self._route_capacity_states[route.route_key]
                    )
                    and (
                        not self._route_has_concurrent_capacity(
                            self._route_capacity_states[route.route_key]
                        )
                        or not self._model_capacity_available(
                            self._endpoint_capacity_states[route.slot_key], route.model
                        )
                    )
                    for route in active_routes
                )
                wait_until = min(
                    self._route_next_available_at(route, now) for route in active_routes
                )
                wait_time = max(0.05, min(wait_until - now, 10.0))
                if token is not None:
                    wait_time = min(wait_time, 0.05)
                    remaining = token.remaining_seconds()
                    if remaining is not None:
                        wait_time = min(wait_time, max(0.01, remaining))
                self._log_base_url_wait(blocked_by_concurrency_only, wait_time, now)
                with self._measure_wait(
                    "semaphore_wait" if blocked_by_concurrency_only else "cooldown_wait"
                ):
                    self._base_url_condition.wait(timeout=wait_time)

    def _release_route(self, route: _RouteState) -> None:
        with self._base_url_condition:
            rcap = self._route_capacity_states.get(route.route_key)
            if rcap is not None:
                rcap.in_flight = max(0, rcap.in_flight - 1)
            endpoint = self._endpoint_capacity_states.get(route.slot_key)
            if endpoint is not None:
                if self.adaptive_start:
                    window = self._window(endpoint, route.model)
                    window.in_flight = max(0, window.in_flight - 1)
                endpoint.in_flight = max(0, endpoint.in_flight - 1)
            self._global_capacity_state.in_flight = max(
                0,
                self._global_capacity_state.in_flight - 1,
            )
            self._owned_in_flight = max(0, self._owned_in_flight - 1)
            thread = threading.get_ident()
            if self._request_threads.get(thread, 0) <= 1:
                self._request_threads.pop(thread, None)
            else:
                self._request_threads[thread] -= 1
            drained = self._closed and not self._owned_in_flight
            self._base_url_condition.notify_all()
        if drained:
            self._close_sessions()

    def _mark_route_cooldown(
        self,
        route: _RouteState,
        seconds: float,
        *,
        record_failure: bool = True,
    ) -> float:
        """Cool one (base_url, api_key, model) route and escalate to slot/base_url if all fail."""
        if seconds <= 0:
            return 0.0
        now = time.monotonic()
        with self._base_url_condition:
            routes = self._ensure_routes_synced()
            rcap = self._route_capacity_states[route.route_key]
            if record_failure:
                rcap.consecutive_failures += 1
                rcap.overload_events += 1
            desired_until = now + seconds
            rcap.cooldown_until = max(rcap.cooldown_until, desired_until)

            # Level 1 -> Slot: if EVERY model on this (base_url, api_key) slot is now cooling,
            # mirror the earliest recovery time onto the slot state (preserving single-model
            # slot-cooldown invariants and test-fixture clamping via _mark_base_url_cooldown).
            slot_routes = [r for r in routes if r.slot_key == route.slot_key]
            if slot_routes and all(
                self._route_capacity_states[r.route_key].cooldown_until > now for r in slot_routes
            ):
                min_slot_until = min(
                    self._route_capacity_states[r.route_key].cooldown_until for r in slot_routes
                )
                slot_wait = max(0.0, min_slot_until - now)
                before_slot = route.slot_state.cooldown_until
                self._mark_base_url_cooldown(route.slot_state, slot_wait)
                actual_slot_until = route.slot_state.cooldown_until
                # Honor monkeypatched clamping on _mark_base_url_cooldown in unit tests.
                if actual_slot_until > before_slot and actual_slot_until < min_slot_until - 1e-6:
                    for r in slot_routes:
                        self._route_capacity_states[r.route_key].cooldown_until = min(
                            self._route_capacity_states[r.route_key].cooldown_until,
                            actual_slot_until,
                        )
                    desired_until = min(desired_until, actual_slot_until)

            # Level 2 -> base_url: if EVERY (api_key, model) route under this base_url is
            # currently cooling, back off the entire base_url.
            url_routes = [r for r in routes if r.url == route.url]
            if url_routes and all(
                max(
                    self._route_capacity_states[r.route_key].cooldown_until,
                    self._cooldown_until(r.slot_state),
                )
                > now
                for r in url_routes
            ):
                health = _BASE_URL_HEALTH_STATES.setdefault(
                    route.url, _BaseUrlHealthState(route.url)
                )
                health.consecutive_all_down_events += 1
                min_url_until = min(
                    max(
                        self._route_capacity_states[r.route_key].cooldown_until,
                        self._cooldown_until(r.slot_state),
                    )
                    for r in url_routes
                )
                min_remaining = max(0.0, min_url_until - now)
                # Only escalate base_url backoff beyond route cooldown when multiple routes
                # actually share the base_url (or repeated all-down waves occur).
                if len(url_routes) > 1 or health.consecutive_all_down_events > 1:
                    escalated = min(2 ** min(health.consecutive_all_down_events - 1, 5), 30.0)
                    # Respect test clamping if min_remaining was clamped to tiny ms.
                    url_wait = (
                        min_remaining
                        if min_remaining <= 0.01 and seconds > 0.1
                        else max(min_remaining, escalated)
                    )
                else:
                    url_wait = min_remaining
                health.cooldown_until = max(health.cooldown_until, now + url_wait)
                if len(url_routes) > 1:
                    logger.warning(
                        "All %d route(s) under LLM base_url %s are unavailable; "
                        "backing off entire base_url for %.1fs",
                        len(url_routes),
                        route.url,
                        url_wait,
                    )
            self._base_url_condition.notify_all()
            return max(0.0, desired_until - now)

    def _record_route_success(self, route: _RouteState, duration: float = 0.0) -> None:
        with self._base_url_condition:
            rcap = self._route_capacity_states.get(route.route_key)
            if rcap is not None:
                rcap.consecutive_failures = 0
            health = _BASE_URL_HEALTH_STATES.get(route.url)
            if health is not None:
                health.consecutive_all_down_events = 0
        self._record_endpoint_success(route.slot_state, duration, route.model)

    def _select_base_url(self, model: str = "") -> _BaseUrlState:
        while True:
            token = current_cancellation_token()
            if token is not None:
                token.raise_if_cancelled()
            now = time.monotonic()
            with self._base_url_condition:
                if self._closed:
                    raise RuntimeError("LLM client is closed")
                for state in self._base_url_states:
                    self._prune_recent_requests(state, now)
                    self._prune_endpoint_requests(
                        self._endpoint_capacity_states[state.slot_key],
                        now,
                    )

                has_global_capacity = self._has_global_concurrent_capacity()
                candidates = [
                    state
                    for state in self._base_url_states
                    if (
                        has_global_capacity
                        and self._cooldown_until(state) <= now
                        and self._has_minute_capacity(self._endpoint_capacity_states[state.slot_key])
                        and self._model_capacity_available(self._endpoint_capacity_states[state.slot_key], model)
                    )
                ]
                if candidates:
                    selected = min(
                        candidates,
                        key=lambda state: (
                            self._endpoint_weight(state.slot_key, model) if self.adaptive_start else 0,
                            len(self._endpoint_capacity_states[state.slot_key].requests_started),
                            self._endpoint_capacity_states[state.slot_key].in_flight,
                            len(state.requests_started),
                        ),
                    )
                    selected.requests_started.append(now)
                    endpoint = self._endpoint_capacity_states[selected.slot_key]
                    endpoint.requests_started.append(now)
                    endpoint.total_requests += 1
                    if self.adaptive_start:
                        self._window(endpoint, model).in_flight += 1
                    endpoint.in_flight += 1
                    self._global_capacity_state.in_flight += 1
                    self._owned_in_flight += 1
                    thread = threading.get_ident()
                    self._request_threads[thread] = self._request_threads.get(thread, 0) + 1
                    return selected

                blocked_by_concurrency_only = (
                    not has_global_capacity
                    and any(
                        self._cooldown_until(state) <= now
                        and self._has_minute_capacity(self._endpoint_capacity_states[state.slot_key])
                        for state in self._base_url_states
                    )
                ) or any(
                    self._cooldown_until(state) <= now
                    and self._has_minute_capacity(self._endpoint_capacity_states[state.slot_key])
                    and not self._model_capacity_available(self._endpoint_capacity_states[state.slot_key], model)
                    for state in self._base_url_states
                )
                wait_until = min(
                    self._next_available_at(state, now, model) for state in self._base_url_states
                )

                wait_time = max(0.05, min(wait_until - now, 10.0))
                if token is not None:
                    # Cancellation and tighter parent deadlines do not notify
                    # the shared capacity condition.
                    wait_time = min(wait_time, 0.05)
                    remaining = token.remaining_seconds()
                    if remaining is not None:
                        wait_time = min(wait_time, max(0.01, remaining))
                self._log_base_url_wait(blocked_by_concurrency_only, wait_time, now)
                with self._measure_wait(
                    "semaphore_wait" if blocked_by_concurrency_only else "cooldown_wait"
                ):
                    self._base_url_condition.wait(timeout=wait_time)

    def _release_base_url(self, state: _BaseUrlState, model: str = "") -> None:
        with self._base_url_condition:
            endpoint = self._endpoint_capacity_states.get(state.slot_key)
            if endpoint is not None:
                if self.adaptive_start:
                    window = self._window(endpoint, model)
                    window.in_flight = max(0, window.in_flight - 1)
                endpoint.in_flight = max(0, endpoint.in_flight - 1)
            self._global_capacity_state.in_flight = max(
                0,
                self._global_capacity_state.in_flight - 1,
            )
            self._owned_in_flight = max(0, self._owned_in_flight - 1)
            thread = threading.get_ident()
            if self._request_threads.get(thread, 0) <= 1:
                self._request_threads.pop(thread, None)
            else:
                self._request_threads[thread] -= 1
            drained = self._closed and not self._owned_in_flight
            self._base_url_condition.notify_all()
        if drained:
            self._close_sessions()

    def _mark_base_url_cooldown(self, state: _BaseUrlState, seconds: float) -> None:
        if seconds <= 0:
            return
        until = time.monotonic() + seconds
        with self._base_url_condition:
            state.cooldown_until = max(state.cooldown_until, until)
            endpoint = self._endpoint_capacity_states[state.slot_key]
            endpoint.cooldown_until = max(endpoint.cooldown_until, until)
            self._base_url_condition.notify_all()

    def _cooldown_until(self, state: _BaseUrlState) -> float:
        return max(state.cooldown_until, self._endpoint_capacity_states[state.slot_key].cooldown_until)

    def _mark_all_base_urls_cooldown(self, seconds: float) -> None:
        if seconds <= 0:
            return
        until = time.monotonic() + seconds
        with self._base_url_condition:
            for state in self._base_url_states:
                state.cooldown_until = max(state.cooldown_until, until)
            self._base_url_condition.notify_all()

    def _log_base_url_wait(
        self,
        blocked_by_concurrency_only: bool,
        wait_time: float,
        now: float,
    ) -> None:
        if blocked_by_concurrency_only:
            if now - self._last_concurrency_wait_log_at < 5.0:
                return
            self._last_concurrency_wait_log_at = now
            logger.debug(
                "All LLM base_urls are at configured concurrency capacity; waiting %.1fs...",
                wait_time,
            )
            return

        if now - self._last_rate_wait_log_at < 5.0:
            return
        self._last_rate_wait_log_at = now
        logger.warning(
            "All LLM base_urls are at rate capacity or cooling down; waiting %.1fs...",
            wait_time,
        )

    def _prune_recent_requests(self, state: _BaseUrlState, now: float) -> None:
        while state.requests_started and now - state.requests_started[0] >= 60.0:
            state.requests_started.popleft()

    @staticmethod
    def _prune_endpoint_requests(
        state: _EndpointCapacityState,
        now: float,
    ) -> None:
        while state.requests_started and now - state.requests_started[0] >= 60.0:
            state.requests_started.popleft()

    @staticmethod
    def _has_minute_capacity(state: _EndpointCapacityState) -> bool:
        if state.rate_limit_per_minute <= 0:
            return True
        return len(state.requests_started) < state.rate_limit_per_minute

    def _has_concurrent_capacity(self, state: _EndpointCapacityState) -> bool:
        if state.max_concurrent_requests <= 0:
            return True
        return state.in_flight < state.max_concurrent_requests

    def _has_global_concurrent_capacity(self) -> bool:
        hard_limit = self._global_capacity_state.hard_max_concurrent_requests
        if hard_limit <= 0:
            return True
        return self._global_capacity_state.in_flight < hard_limit

    def _next_available_at(self, state: _BaseUrlState, now: float, model: str = "") -> float:
        endpoint = self._endpoint_capacity_states[state.slot_key]
        available_at = max(self._cooldown_until(state), now)
        if (
            endpoint.rate_limit_per_minute > 0
            and len(endpoint.requests_started) >= endpoint.rate_limit_per_minute
        ):
            available_at = max(available_at, endpoint.requests_started[0] + 60.0)
        if not self._model_capacity_available(endpoint, model):
            available_at = max(available_at, now + 0.5)
        if not self._has_global_concurrent_capacity():
            available_at = max(available_at, now + 0.5)
        return available_at

    def _record_endpoint_success(self, state: _BaseUrlState, duration: float = 0, model: str = "") -> None:
        endpoint = self._endpoint_capacity_states[state.slot_key]
        with self._base_url_condition:
            hard_limit = endpoint.hard_max_concurrent_requests
            if self.adaptive_start:
                window = self._window(endpoint, model)
                previous = window.limit
                window.success(duration, window.in_flight, self._endpoint_ceiling(endpoint), self.AIMD_SUCCESS_THRESHOLD)
                if window.limit < previous:
                    endpoint.overload_events += 1
                self._base_url_condition.notify_all()
                return
            if hard_limit <= 0 or endpoint.max_concurrent_requests >= hard_limit:
                endpoint.success_streak = 0
                return
            endpoint.success_streak += 1
            if endpoint.success_streak < self.AIMD_SUCCESS_THRESHOLD:
                return
            endpoint.max_concurrent_requests = min(
                hard_limit,
                endpoint.max_concurrent_requests + 1,
            )
            endpoint.adaptive_limit = (
                endpoint.max_concurrent_requests
                if endpoint.max_concurrent_requests < hard_limit
                else 0
            )
            endpoint.success_streak = 0
            self._base_url_condition.notify_all()
            logger.info(
                "LLM endpoint %s AIMD increased concurrency to %d/%d",
                state.url,
                endpoint.max_concurrent_requests,
                hard_limit,
            )

    def _record_endpoint_overload(
        self,
        state: _BaseUrlState,
        *,
        reason: str,
        model: str = "",
    ) -> None:
        endpoint = self._endpoint_capacity_states[state.slot_key]
        with self._base_url_condition:
            if self.adaptive_start:
                self._window(endpoint, model).overload(self._endpoint_ceiling(endpoint))
                endpoint.overload_events += 1
                self._base_url_condition.notify_all()
                return
            current_limit = (
                endpoint.max_concurrent_requests or endpoint.hard_max_concurrent_requests
            )
            if current_limit <= 1:
                endpoint.adaptive_limit = 1
                endpoint.max_concurrent_requests = 1
                endpoint.success_streak = 0
                endpoint.overload_events += 1
                return
            reduced_limit = max(
                2,
                int(current_limit * self.AIMD_DECREASE_FACTOR),
            )
            endpoint.max_concurrent_requests = min(current_limit, reduced_limit)
            endpoint.adaptive_limit = endpoint.max_concurrent_requests
            endpoint.success_streak = 0
            endpoint.overload_events += 1
            self._base_url_condition.notify_all()
            if endpoint.max_concurrent_requests < current_limit:
                logger.warning(
                    "LLM endpoint %s AIMD reduced concurrency from %d to %d (%s)",
                    state.url,
                    current_limit,
                    endpoint.max_concurrent_requests,
                    reason,
                )
            else:
                logger.debug(
                    "LLM endpoint %s remains at AIMD concurrency floor %d (%s)",
                    state.url,
                    endpoint.max_concurrent_requests,
                    reason,
                )

    @staticmethod
    def _retry_after_seconds(response: requests.Response) -> Optional[float]:
        retry_after = response.headers.get("Retry-After")
        if not retry_after:
            return None
        try:
            return max(0.0, float(retry_after))
        except ValueError:
            pass
        try:
            retry_at = parsedate_to_datetime(retry_after)
            return max(0.0, float(retry_at.timestamp() - time.time()))
        except (TypeError, ValueError, OverflowError):
            return None

    @classmethod
    def _is_too_many_open_files(cls, error: BaseException) -> bool:
        pending: List[Any] = [error]
        seen: set[int] = set()
        while pending:
            current = pending.pop()
            if current is None:
                continue
            current_id = id(current)
            if current_id in seen:
                continue
            seen.add(current_id)
            if isinstance(current, OSError) and current.errno == errno.EMFILE:
                return True
            if getattr(current, "errno", None) == errno.EMFILE:
                return True
            text = str(current)
            if "[Errno 24]" in text or "Too many open files" in text:
                return True
            if isinstance(current, BaseException):
                pending.append(current.__cause__)
                pending.append(current.__context__)
                pending.extend(arg for arg in current.args if isinstance(arg, BaseException))
        return False

    @classmethod
    def _endpoint_overload_reason(cls, error: BaseException) -> Optional[str]:
        """Classify transient endpoint failures that require AIMD load shedding."""
        if isinstance(error, ChatProtocolError):
            return None
        pending: List[Any] = [error]
        seen: set[int] = set()
        while pending:
            current = pending.pop()
            if current is None:
                continue
            current_id = id(current)
            if current_id in seen:
                continue
            seen.add(current_id)
            if isinstance(current, (requests.exceptions.Timeout, TimeoutError)):
                return "timeout"
            if isinstance(current, (requests.exceptions.SSLError, ssl.SSLError)):
                return "ssl_error"
            if isinstance(
                current,
                (
                    requests.exceptions.ConnectionError,
                    requests.exceptions.ChunkedEncodingError,
                    ConnectionError,
                ),
            ):
                return "connection_error"
            if isinstance(current, BaseException):
                pending.append(current.__cause__)
                pending.append(current.__context__)
                pending.extend(arg for arg in current.args if isinstance(arg, BaseException))
        return None

    def _recover_from_local_fd_exhaustion(
        self,
        error: BaseException,
        cooldown_seconds: float,
    ) -> None:
        logger.warning(
            "Local file descriptor exhaustion while calling LLM; closing current "
            "thread HTTP session and cooling all base_urls for %.1fs: %s",
            cooldown_seconds,
            error,
        )
        self.close_thread_session()
        self._mark_all_base_urls_cooldown(cooldown_seconds)

    # ------------------------------------------------------------------
    # Conversation recording helpers. Every helper is a no-op unless the
    # process-wide recorder is enabled (verbose runs) and a trace session
    # exists, so instrumented call sites carry no overhead otherwise.
    # ------------------------------------------------------------------

    @staticmethod
    def _tools_schema_hash(tools_schema: Optional[List[Dict[str, Any]]]) -> Optional[str]:
        if not tools_schema:
            return None
        try:
            canonical = json.dumps(tools_schema, ensure_ascii=False, sort_keys=True, default=str)
        except (TypeError, ValueError):
            canonical = repr(tools_schema)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    # ------------------------------------------------------------------
    # HTTP 4xx wire-shape diagnostics. Customer gateways validate payloads
    # with different strictness than the local benchmark replay, so a 400
    # must be diagnosable from logs alone. These helpers never log message
    # contents; they only summarize protocol fields and JSON-Schema
    # constructs that strict providers are known to reject.
    # ------------------------------------------------------------------

    _MESSAGE_STANDARD_KEYS = frozenset(
        {"role", "content", "tool_calls", "tool_call_id", "name", "reasoning_content"}
    )
    _AUTH_SECRET_PATTERNS: Tuple[tuple[re.Pattern[str], str], ...] = (
        (
            re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)([^\s\"',;}\]]+)"),
            r"\1[redacted]",
        ),
        (
            re.compile(r"(?i)(\bbearer\s+)([A-Za-z0-9._~+/=-]{6,})"),
            r"\1[redacted]",
        ),
        (
            re.compile(
                r"(?i)(\b(?:api[_-]?key|x-api-key|access[_-]?token|secret|password)\s*[:=]\s*[\"']?)([^\s\"',;}\]]+)"
            ),
            r"\1[redacted]",
        ),
        (
            re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
            "[redacted]",
        ),
    )

    def _sanitize_provider_error_text(
        self,
        text: Any,
        *,
        messages: Optional[Sequence[Mapping[str, Any]]] = None,
        max_chars: int = 400,
    ) -> str:
        """Sanitize provider error text for logs: redact credentials and echoed prompts."""
        cleaned = self._redact_credentials(str(text or ""))
        for pattern, replacement in self._AUTH_SECRET_PATTERNS:
            cleaned = pattern.sub(replacement, cleaned)
        if messages:
            for msg in messages:
                if not isinstance(msg, Mapping):
                    continue
                content = msg.get("content")
                if not isinstance(content, str):
                    continue
                stripped = content.strip()
                if len(stripped) >= 16 and stripped in cleaned:
                    cleaned = cleaned.replace(stripped, "[prompt-redacted]")
                else:
                    for line in stripped.splitlines():
                        token = line.strip()
                        if len(token) >= 24 and token in cleaned:
                            cleaned = cleaned.replace(token, "[prompt-redacted]")
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        if len(cleaned) > max_chars:
            cleaned = cleaned[:max_chars] + "..."
        return cleaned

    def _extract_provider_error_detail(
        self,
        body: Any,
        *,
        messages: Optional[Sequence[Mapping[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Extract sanitized structured error fields and concise message from 4xx body."""
        raw = str(body or "").strip()
        if not raw:
            return {}
        parsed: Any = None
        if raw.startswith("{") or raw.startswith("["):
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = None
        detail: Dict[str, Any] = {}
        if isinstance(parsed, dict):
            err = parsed.get("error")
            if isinstance(err, dict):
                for key in ("type", "code", "param"):
                    if err.get(key) is not None and str(err.get(key)).strip():
                        detail[key] = self._sanitize_provider_error_text(
                            err.get(key), messages=messages, max_chars=120
                        )
                if err.get("message") is not None and str(err.get("message")).strip():
                    detail["message"] = self._sanitize_provider_error_text(
                        err.get("message"), messages=messages, max_chars=400
                    )
            elif isinstance(err, str) and err.strip():
                detail["message"] = self._sanitize_provider_error_text(
                    err, messages=messages, max_chars=400
                )
            for key in ("type", "code", "param"):
                if (
                    key not in detail
                    and parsed.get(key) is not None
                    and str(parsed.get(key)).strip()
                ):
                    detail[key] = self._sanitize_provider_error_text(
                        parsed.get(key), messages=messages, max_chars=120
                    )
            if (
                "message" not in detail
                and parsed.get("message") is not None
                and str(parsed.get("message")).strip()
            ):
                detail["message"] = self._sanitize_provider_error_text(
                    parsed.get("message"), messages=messages, max_chars=400
                )
            if "message" not in detail and parsed.get("detail") is not None:
                raw_detail = parsed.get("detail")
                if isinstance(raw_detail, list):
                    parts: List[str] = []
                    for item in raw_detail[:5]:
                        if isinstance(item, dict):
                            loc = ".".join(str(x) for x in (item.get("loc") or []))
                            msg = str(item.get("msg") or "")
                            parts.append(f"{loc}: {msg}" if loc else msg)
                        else:
                            parts.append(str(item))
                    detail["message"] = self._sanitize_provider_error_text(
                        "; ".join(parts), messages=messages, max_chars=400
                    )
                else:
                    detail["message"] = self._sanitize_provider_error_text(
                        raw_detail, messages=messages, max_chars=400
                    )
        if not detail:
            detail["body"] = self._sanitize_provider_error_text(
                raw, messages=messages, max_chars=400
            )
        return detail

    @classmethod
    def _collect_json_schema_flags(
        cls,
        node: Any,
        flags: Dict[str, int],
        depth: int = 0,
    ) -> None:
        """Count JSON-Schema constructs that strict provider validators reject."""
        if depth > 16 or not isinstance(node, dict):
            return
        if isinstance(node.get("type"), list):
            flags["type_union"] = flags.get("type_union", 0) + 1
        for keyword in (
            "$defs",
            "$ref",
            "$schema",
            "oneOf",
            "anyOf",
            "allOf",
            "pattern",
            "patternProperties",
            "format",
            "minLength",
            "maxLength",
            "minItems",
            "maxItems",
            "exclusiveMinimum",
            "exclusiveMaximum",
        ):
            if keyword in node:
                flags[keyword] = flags.get(keyword, 0) + 1
        if node.get("additionalProperties") is False:
            flags["additionalProperties_false"] = flags.get("additionalProperties_false", 0) + 1
        for key, value in node.items():
            if key in ("properties", "$defs", "patternProperties") and isinstance(value, dict):
                for child in value.values():
                    cls._collect_json_schema_flags(child, flags, depth + 1)
            elif key in ("items", "additionalProperties", "not", "if", "then", "else"):
                cls._collect_json_schema_flags(value, flags, depth + 1)
            elif key in ("oneOf", "anyOf", "allOf", "prefixItems") and isinstance(value, list):
                for child in value:
                    cls._collect_json_schema_flags(child, flags, depth + 1)

    def _log_http_4xx_diagnostics(
        self,
        *,
        model: str,
        base_url: str,
        status: int,
        response_body: Any,
        payload: Dict[str, Any],
    ) -> None:
        """Log a compact, content-free wire-shape summary of a rejected request.

        Emitted on every HTTP 4xx (including every provider validator 400) so
        the offending protocol field can be identified from customer-environment
        logs: exact top-level payload fields, ``max_tokens``, the ``tool_choice``
        form, ``response_format`` detail, per-role message counts, whether any
        assistant message would replay ``reasoning_content``, unexpected message
        keys, tool names, a tools-schema hash, and JSON-Schema feature flags.
        Never raises; diagnostics must not mask the original failure.
        """
        try:
            messages = payload.get("messages")
            roles: List[str] = []
            role_counts: Dict[str, int] = {}
            extra_message_keys: set = set()
            assistant_with_reasoning = 0
            prompt_chars = 0
            if isinstance(messages, list):
                for message in messages:
                    if not isinstance(message, dict):
                        roles.append("<non-dict>")
                        continue
                    role = str(message.get("role") or "<missing>")
                    roles.append(role)
                    role_counts[role] = role_counts.get(role, 0) + 1
                    content = message.get("content")
                    if isinstance(content, str):
                        prompt_chars += len(content)
                    if role == "assistant" and message.get("reasoning_content") is not None:
                        assistant_with_reasoning += 1
                    extra_message_keys.update(
                        str(key) for key in message.keys() if key not in self._MESSAGE_STANDARD_KEYS
                    )
            tools = payload.get("tools")
            tool_names: List[str] = []
            schema_flags: Dict[str, int] = {}
            if isinstance(tools, list):
                for tool in tools:
                    function = tool.get("function") if isinstance(tool, dict) else None
                    name = function.get("name") if isinstance(function, dict) else None
                    tool_names.append(str(name) if name else "<missing>")
                    parameters = function.get("parameters") if isinstance(function, dict) else None
                    self._collect_json_schema_flags(parameters, schema_flags)
            response_format = payload.get("response_format")
            response_format_summary: Any = None
            if isinstance(response_format, dict):
                response_format_summary = {"type": response_format.get("type")}
                json_schema = response_format.get("json_schema")
                if isinstance(json_schema, dict):
                    response_format_summary["json_schema.name"] = json_schema.get("name")
                    response_format_summary["json_schema.strict"] = json_schema.get("strict")
            diag = {
                "model": model,
                "base_url": base_url,
                "status": status,
                "payload_fields": sorted(str(key) for key in payload.keys()),
                "max_tokens": payload.get("max_tokens"),
                "temperature": payload.get("temperature"),
                "thinking": payload.get("thinking"),
                "reasoning_effort": payload.get("reasoning_effort"),
                "tool_choice": payload.get("tool_choice"),
                "response_format": response_format_summary,
                "message_count": len(roles),
                "prompt_chars": prompt_chars,
                "role_counts": role_counts,
                "role_tail": roles[-6:],
                "assistant_with_reasoning_content": assistant_with_reasoning,
                "message_extra_keys": sorted(extra_message_keys),
                "tool_names": tool_names,
                "tools_schema_hash": self._tools_schema_hash(
                    tools if isinstance(tools, list) else None
                ),
                "tool_schema_flags": schema_flags,
                "stream": payload.get("stream"),
                "stream_options": payload.get("stream_options"),
            }
            logger.warning(
                "[LLM-4xx-DIAG] %s",
                json.dumps(diag, ensure_ascii=False, default=str),
            )
            logger.warning(
                "[LLM-4xx-DIAG] provider_error: %s",
                self._provider_error_summary(status, response_body),
            )
            error_detail = self._extract_provider_error_detail(
                response_body,
                messages=messages if isinstance(messages, list) else None,
            )
            if error_detail:
                logger.warning(
                    "[LLM-4xx-DIAG] provider_error_detail: %s",
                    json.dumps(error_detail, ensure_ascii=False, default=str),
                )
        except Exception:
            logger.warning("[LLM-4xx-DIAG] failed to summarize rejected payload", exc_info=True)

    @staticmethod
    def _record_chat_exchange(
        recorder: Any,
        trace_session: Optional[ConversationSession],
        created_trace_session: bool,
        *,
        iteration: Optional[int],
        messages: List[Dict[str, Any]],
        assembled_message: Dict[str, Any],
        finish_reason: Optional[str],
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        duration_ms: int,
        attempt_count: int,
        base_url: str,
        usage_event: Optional[Mapping[str, Any]] = None,
        usage_attribution: Optional[Mapping[str, Any]] = None,
    ) -> None:
        if not (recorder and trace_session):
            return
        usage_event_id = None
        if isinstance(usage_event, Mapping):
            usage_event_id = usage_event.get("sequence")
        recorder.record_exchange(
            trace_session,
            iteration,
            _without_image_urls(messages),
            ({"role": "assistant", "content": "[vision response]"} if any(
                isinstance(m.get("content"), list) for m in messages
            ) else assembled_message),
            finish_reason,
            model,
            prompt_tokens,
            completion_tokens,
            duration_ms=duration_ms,
            attempt_count=attempt_count,
            base_url=base_url,
            usage_event_id=usage_event_id,
            attribution=dict(usage_attribution) if usage_attribution else None,
        )
        if created_trace_session:
            recorder.record_session_end(
                trace_session,
                iteration or 1,
                prompt_tokens + completion_tokens,
                truncated=finish_reason == "length",
                cumulative_prompt_tokens=prompt_tokens,
                cumulative_completion_tokens=completion_tokens,
                cumulative_total_tokens=prompt_tokens + completion_tokens,
                finish_reason=finish_reason,
            )

    @staticmethod
    def _record_attempt_failure(
        trace_session: Optional[ConversationSession],
        iteration: Optional[int],
        *,
        model: Optional[str],
        base_url: Optional[str],
        attempt: Optional[int],
        outcome: str,
        error: Optional[str] = None,
        delay_ms: Optional[int] = None,
    ) -> None:
        recorder = get_conversation_recorder()
        if recorder is None or trace_session is None:
            return
        recorder.record_attempt_failure(
            trace_session,
            iteration,
            model=model,
            base_url=base_url,
            attempt=attempt,
            outcome=outcome,
            error=error,
            delay_ms=delay_ms,
        )

    @staticmethod
    def _attempt_failure_outcome(error: BaseException) -> str:
        if isinstance(error, requests.exceptions.Timeout):
            return "timeout"
        if isinstance(error, requests.exceptions.SSLError):
            return "tls_error"
        if isinstance(error, requests.exceptions.ConnectionError):
            return "connect_error"
        return "request_error"

    @staticmethod
    def _record_control_event(
        trace_session: Optional[ConversationSession],
        iteration: int,
        kind: str,
        detail: Optional[Mapping[str, Any]] = None,
    ) -> None:
        recorder = get_conversation_recorder()
        if recorder is None or trace_session is None:
            return
        recorder.record_iteration_control(
            trace_session,
            iteration,
            kind,
            dict(detail) if detail else None,
        )

    @staticmethod
    def _record_loop_guard_event(
        trace_session: Optional[ConversationSession],
        iteration: int,
        **fields: Any,
    ) -> None:
        recorder = get_conversation_recorder()
        if recorder is None or trace_session is None:
            return
        recorder.record_loop_guard(trace_session, iteration, **fields)

    @classmethod
    def _strict_tool_schemas(cls, tools: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Create OpenAI strict schemas while retaining nullable optional fields."""

        def strict_value(schema: Any, *, optional: bool = False) -> Any:
            if not isinstance(schema, dict):
                return schema
            result = dict(schema)
            properties = result.get("properties")
            if isinstance(properties, dict):
                originally_required = set(result.get("required") or [])
                result["properties"] = {
                    name: strict_value(value, optional=name not in originally_required)
                    for name, value in properties.items()
                }
                result["required"] = list(properties)
                result["additionalProperties"] = False
            if isinstance(result.get("items"), dict):
                result["items"] = strict_value(result["items"])
            for keyword in ("oneOf", "anyOf"):
                variants = result.get(keyword)
                if isinstance(variants, list):
                    result[keyword] = [strict_value(variant) for variant in variants]
            definitions = result.get("$defs")
            if isinstance(definitions, dict):
                result["$defs"] = {
                    name: strict_value(definition) for name, definition in definitions.items()
                }
            if optional:
                schema_type = result.get("type")
                if schema_type is None or any(key in result for key in ("oneOf", "anyOf", "const")):
                    # Keep every original restriction on the non-null branch.
                    # Replacing an existing union silently accepts arbitrary values.
                    return {"anyOf": [result, {"type": "null"}]}
                if isinstance(schema_type, str):
                    result["type"] = [schema_type, "null"]
                elif isinstance(schema_type, list) and "null" not in schema_type:
                    result["type"] = [*schema_type, "null"]
                if isinstance(result.get("enum"), list) and None not in result["enum"]:
                    result["enum"] = [*result["enum"], None]
            return result

        strict_tools: List[Dict[str, Any]] = []
        for tool in tools:
            copied = json.loads(json.dumps(tool))
            function = copied.get("function")
            if isinstance(function, dict):
                function["parameters"] = strict_value(function.get("parameters") or {})
                function["strict"] = True
            strict_tools.append(copied)
        return strict_tools

    @staticmethod
    def _is_tool_schema_rejection(response_text: str) -> bool:
        lowered = str(response_text or "").lower()
        return any(
            marker in lowered
            for marker in (
                "strict",
                "tool schema",
                "function schema",
                "invalid schema",
                "additionalproperties",
            )
        ) or (
            "required" in lowered
            and any(marker in lowered for marker in ("schema", "function", "tool"))
        )

    @staticmethod
    def _error_category(summary: str) -> str:
        match = re.match(r"HTTP (\d{3}):", summary)
        if not match:
            return "transport_error"
        code = match[1]
        if code == "400":
            return ProviderParameterError(summary, "").category
        if code == "429":
            return "429_rate_limit"
        return "5xx_server_error" if code.startswith("5") else f"{code}_request_failed"

    @classmethod
    def _provider_error_summary(cls, status: int, body: Any) -> str:
        """Classify rejected responses without persisting provider-echoed secrets."""

        lowered = str(body or "").lower()
        if status in {401, 403}:
            category = "authentication or authorization rejected"
        elif status == 429:
            category = "rate limited"
        elif cls._is_tool_schema_rejection(lowered) or "schema" in lowered:
            category = "tool schema rejected"
        elif any(
            value in lowered
            for value in (
                "context_length",
                "context length",
                "context window",
                "maximum context",
                "too many tokens",
                "prompt is too long",
            )
        ):
            category = "context length exceeded"
        elif "max_tokens" in lowered:
            category = "max_tokens rejected"
        elif any(
            value in lowered for value in ("thinking", "enable_thinking", "reasoning_effort")
        ):
            category = "thinking/reasoning parameter rejected"
        elif "stream_options" in lowered:
            category = "stream_options rejected"
        elif "temperature" in lowered:
            category = "temperature parameter rejected"
        elif any(
            value in lowered
            for value in (
                "extra_forbidden",
                "extra inputs are not permitted",
                "unexpected keyword",
                "unknown parameter",
                "unrecognized request argument",
                "unsupported parameter",
                "additional properties are not allowed",
            )
        ):
            category = "unsupported parameter rejected"
        elif any(
            value in lowered for value in ("content_filter", "content_policy", "safety", "sensitive")
        ):
            category = "content policy rejected"
        elif status >= 500:
            category = "provider server error"
        else:
            category = "request rejected"
        return f"HTTP {status}: {category}"

    @classmethod
    def _optional_params_to_strip_on_4xx(
        cls,
        payload: Mapping[str, Any],
        error: ProviderParameterError,
    ) -> List[str]:
        """Return optional non-standard fields to strip for one compatibility retry on 400/422."""
        if error.category in {"400_max_tokens_exceeded", "400_schema_invalid"}:
            return []
        lowered = error.raw_body_lower
        explicit: List[str] = []
        if "thinking" in payload and (
            "thinking" in lowered or "enable_thinking" in lowered
        ):
            explicit.append("thinking")
        if "reasoning_effort" in payload and (
            "reasoning_effort" in lowered or "reasoning" in lowered
        ):
            explicit.append("reasoning_effort")
        if "stream_options" in payload and "stream_options" in lowered:
            explicit.append("stream_options")
        if explicit:
            return explicit
        thinking_present = [key for key in ("thinking", "reasoning_effort") if key in payload]
        if thinking_present:
            return thinking_present
        if "stream_options" in payload and any(
            marker in lowered
            for marker in (
                "extra_forbidden",
                "extra inputs are not permitted",
                "unexpected keyword",
                "unknown parameter",
                "unrecognized request argument",
                "unsupported parameter",
                "additional properties are not allowed",
            )
        ):
            return ["stream_options"]
        return []

    @complete_session_lifecycle
    def chat_completion(
        self,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        response_format: Optional[Dict[str, Any]] = None,
        thinking: Optional[Dict[str, Any]] = None,
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
        trace_agent: Optional[str] = None,
        trace_label: Optional[str] = None,
        trace_iteration: Optional[int] = None,
        trace_session: Optional[ConversationSession] = None,
        usage_attribution: Optional[Mapping[str, Any]] = None,
        reasoning_effort: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Send chat completion request with model fallback.
        """
        token = current_cancellation_token()
        if token is not None:
            token.raise_if_cancelled()
        last_error = None
        last_parameter_error: Optional[ProviderParameterError] = None
        last_context_error: Optional[ContextWindowExceeded] = None
        original_messages = messages
        has_images = any(
            isinstance(part, dict) and part.get("type") == "image_url"
            for message in messages if isinstance(message.get("content"), list)
            for part in message["content"]
        )
        recorder = get_conversation_recorder()
        created_trace_session = False
        if recorder and trace_session is None:
            trace_session = recorder.begin_session(
                trace_agent or "direct_chat",
                trace_label,
                tools_schema_hash=self._tools_schema_hash(tools),
            )
            created_trace_session = True

        portable_tools = tools
        with self._tool_schema_lock:
            portable_only = self._portable_tool_schema_only
        strict_fallback_used = False

        routes = self._ensure_routes_synced()
        if not routes:
            raise RuntimeError(f"All models failed. Last error: {last_error}")

        total_attempts = (self.max_retries + 1) * max(1, len(routes))
        attempt = 0
        attempts_by_model: Dict[str, int] = {}
        clamped_routes: Set[tuple[str, str, str]] = set()
        route_max_tokens: Dict[tuple[str, str, str], int] = {}
        route_context_limits: Dict[tuple[str, str, str], int] = {}
        route_omitted_params: Dict[tuple[str, str, str], Set[str]] = {}
        pending_persist_omitted: Dict[tuple[str, str, str], Set[str]] = {}
        excluded_routes: Set[tuple[str, str, str]] = set()
        excluded_slots: Set[tuple[str, str]] = set()
        transient_auth_retries_by_slot: Dict[tuple[str, str], int] = {}
        fallback_recorded_models: Set[str] = set()
        preferred_route_key: Optional[tuple[str, str, str]] = None
        last_failed_model: Optional[str] = None
        retry_transient = False
        retry_transient_auth = False

        def _maybe_record_model_fallback(
            failed_model: str,
            reason: Optional[str],
            *,
            force: bool = False,
        ) -> None:
            if failed_model in fallback_recorded_models:
                return
            remaining_for_model = [
                r
                for r in routes
                if r.model == failed_model
                and r.route_key not in excluded_routes
                and r.slot_key not in excluded_slots
            ]
            if force or not remaining_for_model:
                fallback_recorded_models.add(failed_model)
                self._record_attempt_failure(
                    trace_session,
                    trace_iteration,
                    model=failed_model,
                    base_url=None,
                    attempt=attempts_by_model.get(failed_model, 0),
                    outcome="model_fallback",
                    error=reason,
                )
                logger.info("Falling back from model %s...", failed_model)

        while (
            attempt < total_attempts
            or (self.retry_until_available and retry_transient)
            or retry_transient_auth
        ):
            retry_transient = False
            retry_transient_auth = False
            token = current_cancellation_token()
            if token is not None:
                token.raise_if_cancelled()

            route = self._select_route(
                excluded_routes=excluded_routes,
                excluded_slots=excluded_slots,
                preferred_route_key=preferred_route_key,
            )
            preferred_route_key = None
            if route is None:
                break

            model = route.model
            endpoint = route.slot_state
            if last_failed_model is not None and last_failed_model != model:
                _maybe_record_model_fallback(last_failed_model, last_error, force=True)
            model_max_tokens = route_max_tokens.get(route.route_key, max_tokens or self.max_tokens)
            with self._tool_schema_lock:
                portable_only = self._portable_tool_schema_only
                learned_omitted = set(
                    self._unsupported_optional_params.get((endpoint.url, model), ())
                )
            omitted_optional = learned_omitted | route_omitted_params.get(route.route_key, set())
            route_supports_structured = (
                route.supports_structured_output
                if route.supports_structured_output is not None
                else self.supports_structured_output
            )
            strict_tools_active = bool(
                route_supports_structured and tools and not portable_only
            )
            request_tool_schemas = (
                self._strict_tool_schemas(tools) if strict_tools_active and tools else tools
            )
            route_ctx_window = self._route_context_window(route)
            context_prompt_limit = route_context_limits.get(route.route_key)

            try:
                messages = self._prepare_messages_for_model(
                    original_messages,
                    model=model,
                    tools=request_tool_schemas,
                    response_format=response_format,
                    max_tokens=model_max_tokens,
                    preserve_reasoning_metadata=True,
                    input_limit=context_prompt_limit,
                    context_window_override=route_ctx_window,
                )
            except ContextWindowExceeded as exc:
                self._release_route(route)
                last_context_error = exc
                last_error = str(exc)
                last_failed_model = model
                excluded_routes.add(route.route_key)
                self._record_control_event(
                    trace_session,
                    trace_iteration or 0,
                    "context_window_exceeded",
                    {"model": model, "base_url": route.url, "error": str(exc)},
                )
                _maybe_record_model_fallback(model, last_error)
                continue

            if messages != original_messages:
                self._record_control_event(
                    trace_session,
                    trace_iteration or 0,
                    "context_compaction",
                    {
                        "model": model,
                        "context_window": route_ctx_window,
                        "estimated_prompt_tokens": self._estimate_request_prompt_tokens(
                            messages,
                            tools=request_tool_schemas,
                            response_format=response_format,
                        ),
                    },
                )

            attempt += 1
            model_attempt = attempts_by_model.get(model, 0) + 1
            attempts_by_model[model] = model_attempt
            logger.info("Using model: %s via %s", model, endpoint.url)

            payload: Dict[str, Any] = {
                "model": model,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": model_max_tokens,
                # Force streaming to bypass middle-proxy timeouts (e.g. 504 on 120s limit)
                "stream": True,
            }
            if "stream_options" not in omitted_optional:
                # OpenAI-compatible streaming APIs only include the terminal usage
                # chunk when explicitly requested.
                payload["stream_options"] = {"include_usage": True}
            if request_tool_schemas:
                payload["tools"] = request_tool_schemas
                payload["tool_choice"] = tool_choice if tool_choice is not None else "auto"
            if response_format:
                payload["response_format"] = response_format
            if reasoning_effort and "reasoning_effort" not in omitted_optional:
                payload["reasoning_effort"] = reasoning_effort
            if thinking and "thinking" not in omitted_optional:
                payload["thinking"] = dict(thinking)

            attempt_payload: Dict[str, Any] = dict(payload)

            post_attempt_delay = 0.0
            response: Optional[requests.Response] = None
            usage_reservation: Optional[TokenUsageReservation] = None
            http_profile = getattr(self.token_usage_ledger, "profile", None)
            category = "transport_error"
            http_status: Optional[int] = None
            usage_settled = False
            request_started: Optional[float] = None
            http_finished: Optional[float] = None
            retry_call, repair_call, new_fact_count = self._usage_call_flags(
                attempt=model_attempt,
                trace_label=trace_label,
                usage_attribution=usage_attribution,
            )
            try:
                url = self._chat_completion_url(endpoint.url)
                requested_max_tokens = self._usage_value(
                    payload.get("max_tokens"),
                    self.max_tokens,
                )
                usage_reservation = self._reserve_scan_usage(
                    messages,
                    tools=request_tool_schemas,
                    response_format=response_format,
                    max_completion_tokens=requested_max_tokens,
                    model=model,
                    trace_agent=trace_agent,
                    trace_label=trace_label,
                    usage_attribution=usage_attribution,
                )
                attempt_payload = dict(payload)
                if usage_reservation is not None:
                    attempt_payload["max_tokens"] = usage_reservation.completion_token_limit

                if self._transport == "curl":
                    request_started = time.monotonic()
                    if http_profile:
                        http_profile.change("inflight_http_requests", 1)
                    assembled_message, finish_reason, provider_usage = self._curl_chat_completion(
                        url,
                        attempt_payload,
                        api_key=endpoint.api_key,
                    )
                    http_finished = time.monotonic()
                    prompt_tokens = self._estimate_request_prompt_tokens(
                        messages, tools=request_tool_schemas, response_format=response_format
                    )
                    completion_tokens = LLMClient.estimate_tokens([assembled_message])
                    usage: Dict[str, Any] = {
                        "prompt_tokens": prompt_tokens,
                        "completion_tokens": completion_tokens,
                        "total_tokens": prompt_tokens + completion_tokens,
                        "estimated": True,
                    }
                    normalized_provider_usage = self._normalized_provider_usage(
                        provider_usage,
                        estimated_prompt_tokens=prompt_tokens,
                        estimated_completion_tokens=completion_tokens,
                    )
                    if normalized_provider_usage:
                        usage.update(normalized_provider_usage)
                    prompt_tokens = usage["prompt_tokens"]
                    completion_tokens = usage["completion_tokens"]
                    duration_seconds = time.monotonic() - request_started
                    self._record_successful_usage(
                        usage,
                        duration_seconds=duration_seconds,
                    )
                    tool_calls = assembled_message.get("tool_calls")
                    tool_call_count = len(tool_calls) if isinstance(tool_calls, list) else 0
                    usage_event = self._settle_scan_usage(
                        usage_reservation,
                        usage,
                        finish_reason=finish_reason,
                        retry=retry_call,
                        repair=repair_call,
                        attempt=model_attempt,
                        tool_call_count=tool_call_count,
                        new_fact_count=new_fact_count,
                        duration_ms=max(0, int(round(duration_seconds * 1000))),
                    )
                    usage_settled = usage_reservation is not None
                    if usage_event is not None:
                        usage["usage_event"] = usage_event
                    logger.info(
                        f"[LLM API Trace] Model: {model} | "
                        f"Prompt ~{prompt_tokens:,} tk | "
                        f"Completion ~{completion_tokens:,} tk | "
                        f"Total ~{prompt_tokens + completion_tokens:,} tk"
                    )
                    self._record_chat_exchange(
                        recorder,
                        trace_session,
                        created_trace_session,
                        iteration=trace_iteration,
                        messages=messages,
                        assembled_message=assembled_message,
                        finish_reason=finish_reason,
                        model=model,
                        prompt_tokens=prompt_tokens,
                        completion_tokens=completion_tokens,
                        duration_ms=max(0, int(round(duration_seconds * 1000))),
                        attempt_count=model_attempt,
                        base_url=endpoint.url,
                        usage_event=usage_event,
                        usage_attribution=usage_attribution,
                    )
                    self._record_route_success(route, duration_seconds)
                    stripped_ok = pending_persist_omitted.pop(route.route_key, None)
                    if stripped_ok:
                        with self._tool_schema_lock:
                            self._unsupported_optional_params.setdefault(
                                (endpoint.url, model), set()
                            ).update(stripped_ok)
                    return {
                        "choices": [
                            {
                                "message": assembled_message,
                                "finish_reason": finish_reason,
                            }
                        ],
                        "model": model,
                        "usage": usage,
                    }

                request_timeout = self.timeout
                if token is not None:
                    remaining = token.remaining_seconds()
                    if remaining is not None:
                        request_timeout = (
                            max(0.1, remaining)
                            if request_timeout is None
                            else max(0.1, min(request_timeout, remaining))
                        )
                request_started = time.monotonic()
                if http_profile:
                    http_profile.change("inflight_http_requests", 1)
                response = self._session_for_thread().post(
                    url,
                    json=cast(Any, attempt_payload),
                    headers={"Authorization": f"Bearer {endpoint.api_key}"},
                    # A .netrc entry for the host would overwrite the slot's header.
                    auth=lambda prepared: prepared,
                    timeout=request_timeout,
                    stream=True,
                )

                if response.status_code == 200:
                    assembled_message, finish_reason, provider_usage = (
                        self._assemble_chat_response_with_usage(response)
                    )
                    http_finished = time.monotonic()

                    prompt_tokens = self._estimate_request_prompt_tokens(
                        messages, tools=request_tool_schemas, response_format=response_format
                    )
                    completion_tokens = LLMClient.estimate_tokens([assembled_message])
                    usage = {
                        "prompt_tokens": prompt_tokens,
                        "completion_tokens": completion_tokens,
                        "total_tokens": prompt_tokens + completion_tokens,
                        "estimated": True,
                    }
                    normalized_provider_usage = self._normalized_provider_usage(
                        provider_usage,
                        estimated_prompt_tokens=prompt_tokens,
                        estimated_completion_tokens=completion_tokens,
                    )
                    if normalized_provider_usage:
                        usage.update(normalized_provider_usage)
                    prompt_tokens = usage["prompt_tokens"]
                    completion_tokens = usage["completion_tokens"]
                    duration_seconds = time.monotonic() - request_started
                    self._record_successful_usage(
                        usage,
                        duration_seconds=duration_seconds,
                    )
                    tool_calls = assembled_message.get("tool_calls")
                    tool_call_count = len(tool_calls) if isinstance(tool_calls, list) else 0
                    usage_event = self._settle_scan_usage(
                        usage_reservation,
                        usage,
                        finish_reason=finish_reason,
                        retry=retry_call,
                        repair=repair_call,
                        attempt=model_attempt,
                        tool_call_count=tool_call_count,
                        new_fact_count=new_fact_count,
                        duration_ms=max(0, int(round(duration_seconds * 1000))),
                    )
                    usage_settled = usage_reservation is not None
                    if usage_event is not None:
                        usage["usage_event"] = usage_event

                    logger.info(
                        f"[LLM API Trace] Model: {model} | "
                        f"Prompt ≈ {prompt_tokens:,} tk | "
                        f"Completion ≈ {completion_tokens:,} tk | "
                        f"Total ≈ {prompt_tokens + completion_tokens:,} tk"
                    )
                    self._record_chat_exchange(
                        recorder,
                        trace_session,
                        created_trace_session,
                        iteration=trace_iteration,
                        messages=messages,
                        assembled_message=assembled_message,
                        finish_reason=finish_reason,
                        model=model,
                        prompt_tokens=prompt_tokens,
                        completion_tokens=completion_tokens,
                        duration_ms=max(0, int(round(duration_seconds * 1000))),
                        attempt_count=model_attempt,
                        base_url=endpoint.url,
                        usage_event=usage_event,
                        usage_attribution=usage_attribution,
                    )

                    self._record_route_success(route, duration_seconds)
                    stripped_ok = pending_persist_omitted.pop(route.route_key, None)
                    if stripped_ok:
                        with self._tool_schema_lock:
                            self._unsupported_optional_params.setdefault(
                                (endpoint.url, model), set()
                            ).update(stripped_ok)
                    return {
                        "choices": [
                            {"message": assembled_message, "finish_reason": finish_reason}
                        ],
                        "model": model,
                        "usage": usage,
                    }

                response_body = self._redact_credentials(response.text)
                http_finished = time.monotonic()
                error_msg = self._provider_error_summary(response.status_code, response_body)
                http_status = response.status_code
                category = self._error_category(error_msg)
                if (
                    response.status_code == 400
                    and error_msg == "HTTP 400: context length exceeded"
                ):
                    raise ProviderContextError(error_msg)
                if 400 <= response.status_code < 500:
                    self._log_http_4xx_diagnostics(
                        model=model,
                        base_url=endpoint.url,
                        status=response.status_code,
                        response_body=response_body,
                        payload=attempt_payload,
                    )
                if (
                    response.status_code == 400
                    and strict_tools_active
                    and not strict_fallback_used
                    and self._is_tool_schema_rejection(response_body)
                ):
                    strict_fallback_used = True
                    with self._tool_schema_lock:
                        self._portable_tool_schema_only = True
                    total_attempts += 1
                    preferred_route_key = route.route_key
                    last_error = error_msg
                    logger.warning(
                        "tool_schema_strict_fallback model=%s endpoint=%s",
                        model,
                        endpoint.url,
                    )
                    self._record_control_event(
                        trace_session,
                        trace_iteration or 0,
                        "tool_schema_strict_fallback",
                        {"model": model, "base_url": endpoint.url},
                    )
                    continue
                if response.status_code in (400, 422):
                    raise ProviderParameterError(error_msg, response_body, response.status_code)
                _TransientHTTPError.raise_if_transient(response.status_code, error_msg)
                logger.warning(
                    "Model %s via %s failed (attempt %d/%s): %s",
                    model,
                    endpoint.url,
                    attempt,
                    total_attempts,
                    error_msg,
                )

                auth_remaining = transient_auth_retries_by_slot.get(
                    route.slot_key, self.TRANSIENT_AUTH_RETRY_LIMIT
                )
                if (
                    response.status_code == 401
                    and auth_remaining > 0
                    and self._has_successful_call()
                ):
                    transient_auth_retries_by_slot[route.slot_key] = auth_remaining - 1
                    retry_transient_auth = True
                    wait_time = self.TRANSIENT_AUTH_RETRY_DELAY_SECONDS
                    self._mark_base_url_cooldown(endpoint, wait_time)
                    post_attempt_delay = wait_time
                    preferred_route_key = route.route_key
                    last_error = error_msg
                    self._record_attempt_failure(
                        trace_session,
                        trace_iteration,
                        model=model,
                        base_url=endpoint.url,
                        attempt=model_attempt,
                        outcome="auth_retry",
                        error=error_msg,
                        delay_ms=int(wait_time * 1000),
                    )
                    logger.warning(
                        "Endpoint %s returned an isolated HTTP 401 after prior "
                        "successful authentication; retrying once after %.1fs",
                        endpoint.url,
                        wait_time,
                    )
                    continue

                self._record_attempt_failure(
                    trace_session,
                    trace_iteration,
                    model=model,
                    base_url=endpoint.url,
                    attempt=model_attempt,
                    outcome=f"http_{response.status_code}",
                    error=error_msg,
                )
                last_error = error_msg
                last_failed_model = model
                if response.status_code in {401, 403}:
                    excluded_slots.add(route.slot_key)
                    self._mark_base_url_cooldown(endpoint, 30.0)
                else:
                    excluded_routes.add(route.route_key)
                    if response.status_code == 404:
                        self._mark_route_cooldown(route, 60.0)
                _maybe_record_model_fallback(model, last_error)
                continue

            except _TransientHTTPError as exc:
                if http_finished is None:
                    http_finished = time.monotonic()
                http_status = exc.status
                last_error = str(exc)
                last_failed_model = model
                category = self._error_category(last_error)
                retry_transient = True
                if http_status in {429, 502, 503, 504}:
                    self._record_endpoint_overload(
                        endpoint, reason=f"http_{http_status}", model=model
                    )
                retry_after = (
                    self._retry_after_seconds(response) if response is not None else None
                )
                rcap = self._route_capacity_states[route.route_key]
                wait_time = retry_after or min(
                    2 ** min(rcap.consecutive_failures, 4), 10
                ) + random.uniform(0, 3)
                effective_wait = self._mark_route_cooldown(route, wait_time)
                self._record_attempt_failure(
                    trace_session,
                    trace_iteration,
                    model=model,
                    base_url=endpoint.url,
                    attempt=model_attempt,
                    outcome="rate_limited" if http_status == 429 else "http_5xx",
                    error=last_error,
                    delay_ms=int(effective_wait * 1000),
                )
                logger.warning(
                    "Model %s via %s failed (attempt %d/%s): %s; cooling down route for %.1fs",
                    model,
                    endpoint.url,
                    attempt,
                    "unbounded" if self.retry_until_available else total_attempts,
                    last_error,
                    effective_wait,
                )
                continue
            except CancellationError:
                if http_finished is None:
                    http_finished = time.monotonic()
                category = "cancelled"
                raise
            except Exception as e:
                if http_finished is None:
                    http_finished = time.monotonic()
                if token is not None:
                    token.raise_if_cancelled()
                status_match = re.match(r"HTTP (\d{3}):", str(e))
                if status_match:
                    http_status = int(status_match[1])
                category = (
                    "timeout"
                    if isinstance(e, (TimeoutError, requests.exceptions.Timeout))
                    else self._error_category(str(e))
                )
                if isinstance(e, ProviderContextError):
                    prompt_size = self._estimate_request_prompt_tokens(
                        messages, tools=request_tool_schemas, response_format=response_format
                    )
                    if route.route_key not in route_context_limits:
                        new_limit = max(1, prompt_size // 2)
                        route_context_limits[route.route_key] = new_limit
                        total_attempts += 1
                        preferred_route_key = route.route_key
                        self._record_control_event(
                            trace_session,
                            trace_iteration or 0,
                            "provider_context_retry",
                            {"model": model, "input_limit": new_limit},
                        )
                        last_error = str(e)
                        continue
                    last_context_error = ContextWindowExceeded(
                        window=route_ctx_window,
                        prompt_tokens=prompt_size,
                        output_tokens=model_max_tokens,
                        margin=max(256, (route_ctx_window + 19) // 20),
                        input_limit=route_context_limits[route.route_key],
                        provider_rejected=True,
                    )
                    last_error = str(last_context_error)
                    last_failed_model = model
                    excluded_routes.add(route.route_key)
                    _maybe_record_model_fallback(model, last_error)
                    continue
                diagnostic = (
                    type(e).__name__
                    if has_images and not isinstance(e, ProviderParameterError)
                    else self._redact_credentials(str(e))
                )
                exception_text = diagnostic
                if (
                    exception_text.startswith("HTTP 400:")
                    and strict_tools_active
                    and not strict_fallback_used
                    and self._is_tool_schema_rejection(exception_text)
                ):
                    strict_fallback_used = True
                    with self._tool_schema_lock:
                        self._portable_tool_schema_only = True
                    total_attempts += 1
                    preferred_route_key = route.route_key
                    last_error = exception_text
                    logger.warning(
                        "tool_schema_strict_fallback model=%s endpoint=%s",
                        model,
                        endpoint.url,
                    )
                    self._record_control_event(
                        trace_session,
                        trace_iteration or 0,
                        "tool_schema_strict_fallback",
                        {"model": model, "base_url": endpoint.url},
                    )
                    continue
                if isinstance(e, ProviderParameterError) or exception_text.startswith("HTTP 400:"):
                    error = (
                        e
                        if isinstance(e, ProviderParameterError)
                        else ProviderParameterError(exception_text, "")
                    )
                    last_parameter_error = error
                    last_error = str(error)
                    last_failed_model = model
                    self._record_attempt_failure(
                        trace_session,
                        trace_iteration,
                        model=model,
                        base_url=endpoint.url,
                        attempt=model_attempt,
                        outcome=error.category,
                        error=last_error,
                    )
                    if (
                        route.route_key not in clamped_routes
                        and 256 <= error.limit < requested_max_tokens
                    ):
                        route_max_tokens[route.route_key] = error.limit
                        total_attempts += 1
                        clamped_routes.add(route.route_key)
                        preferred_route_key = route.route_key
                        logger.warning(
                            "max_tokens_clamped model=%s limit=%d", model, error.limit
                        )
                        self._record_control_event(
                            trace_session,
                            trace_iteration or 0,
                            "max_tokens_clamped",
                            {"limit": error.limit},
                        )
                        continue
                    already_omitted = route_omitted_params.setdefault(route.route_key, set())
                    to_strip = [
                        key
                        for key in self._optional_params_to_strip_on_4xx(attempt_payload, error)
                        if key not in already_omitted
                    ]
                    if to_strip:
                        already_omitted.update(to_strip)
                        pending_persist_omitted.setdefault(route.route_key, set()).update(to_strip)
                        total_attempts += 1
                        preferred_route_key = route.route_key
                        logger.warning(
                            "LLM optional parameter fallback model=%s endpoint=%s stripping=%s",
                            model,
                            endpoint.url,
                            ",".join(to_strip),
                        )
                        self._record_control_event(
                            trace_session,
                            trace_iteration or 0,
                            "optional_param_fallback",
                            {"model": model, "base_url": endpoint.url, "stripped": to_strip},
                        )
                        continue
                    excluded_routes.add(route.route_key)
                    _maybe_record_model_fallback(model, last_error)
                    continue
                local_fd_exhausted = self._is_too_many_open_files(e)
                overload_reason = (
                    None if local_fd_exhausted else self._endpoint_overload_reason(e)
                )
                retry_transient = local_fd_exhausted or overload_reason is not None
                rcap = self._route_capacity_states[route.route_key]
                wait_time = min(
                    2 ** min(rcap.consecutive_failures, 4),
                    10,
                ) + random.uniform(0, 3)
                self._record_attempt_failure(
                    trace_session,
                    trace_iteration,
                    model=model,
                    base_url=endpoint.url,
                    attempt=model_attempt,
                    outcome=self._attempt_failure_outcome(e),
                    error=diagnostic,
                    delay_ms=int(wait_time * 1000),
                )
                if overload_reason is not None:
                    self._record_endpoint_overload(
                        endpoint,
                        reason=overload_reason,
                        model=model,
                    )
                    self._mark_route_cooldown(route, wait_time)
                elif not local_fd_exhausted:
                    # Non-transport error on this route: cool briefly so other models/providers
                    # take over immediately rather than retrying the same broken route back-to-back.
                    self._mark_route_cooldown(route, min(wait_time, 5.0))
                if local_fd_exhausted:
                    wait_time = max(wait_time, self.LOCAL_FD_EXHAUSTION_COOLDOWN_SECONDS)
                    self._recover_from_local_fd_exhaustion(RuntimeError(diagnostic), wait_time)
                remaining_routes = [
                    r
                    for r in routes
                    if r.route_key not in excluded_routes and r.slot_key not in excluded_slots
                ]
                is_last = attempt >= total_attempts and not (
                    self.retry_until_available and retry_transient
                )
                post_attempt_delay = (
                    0.0
                    if is_last or len(remaining_routes) > 1
                    else wait_time
                )
                if is_last:
                    logger.warning(
                        "Model %s via %s request error (attempt %d/%d, final): %s",
                        model,
                        endpoint.url,
                        attempt,
                        total_attempts,
                        diagnostic,
                    )
                else:
                    logger.warning(
                        "Model %s via %s request error "
                        "(attempt %d/%s, switching/retrying after %.1fs): %s",
                        model,
                        endpoint.url,
                        attempt,
                        (
                            "unbounded"
                            if (
                                self.retry_until_available
                                and retry_transient
                                and attempt >= total_attempts
                            )
                            else str(total_attempts)
                        ),
                        wait_time,
                        diagnostic,
                    )
                last_error = diagnostic
                last_failed_model = model
                continue
            finally:
                if request_started is not None:
                    record_io_timing(
                        "llm_http_exec_s",
                        (http_finished if http_finished is not None else time.monotonic())
                        - request_started,
                        http_profile,
                    )
                if request_started is not None and http_profile:
                    http_profile.change("inflight_http_requests", -1)
                if usage_reservation is not None and not usage_settled:
                    try:
                        manager = self.token_usage_ledger
                        if manager is None:
                            raise ValueError("scan token usage ledger is unavailable")
                        duration_ms = (
                            max(0, int(round((time.monotonic() - request_started) * 1000)))
                            if request_started is not None
                            else 0
                        )
                        manager.forfeit(
                            usage_reservation,
                            reason=(str(last_error or "provider_request_failed")[:500]),
                            attempt=model_attempt,
                            error_category=category,
                            http_status=http_status,
                            retry=retry_call,
                            repair=repair_call,
                            duration_ms=duration_ms,
                        )
                    except ValueError:
                        logger.exception(
                            "Failed to settle scan usage for provider attempt %d", attempt
                        )
                if response is not None:
                    close_response = getattr(response, "close", None)
                    if callable(close_response):
                        close_response()
                self._release_route(route)
                if post_attempt_delay > 0:
                    token = current_cancellation_token()
                    with self._measure_wait("backoff_sleep"):
                        if token is None:
                            time.sleep(post_attempt_delay)
                        elif token.wait(post_attempt_delay):
                            token.raise_if_cancelled()

        if last_failed_model is not None:
            _maybe_record_model_fallback(last_failed_model, last_error, force=True)

        if last_context_error is not None and last_error == str(last_context_error):
            raise last_context_error
        if (
            response_format
            and last_parameter_error
            and last_parameter_error.schema_rejected
            and last_error == str(last_parameter_error)
        ):
            raise last_parameter_error
        raise RuntimeError(f"All models failed. Last error: {last_error}")

    def _curl_chat_completion(
        self,
        url: str,
        payload: Dict[str, Any],
        *,
        api_key: str,
    ) -> tuple[Dict[str, Any], str, Dict[str, Any]]:
        """Send a chat completion request through curl.

        This is intentionally opt-in via ``Z_SCOPE_LLM_TRANSPORT=curl``. It is
        useful on Windows/WSL setups where Python's OpenSSL stack cannot reach a
        provider but the system curl/SChannel path can.
        """

        curl_bin = self._curl_executable()
        curl_payload = dict(payload)
        curl_payload["stream"] = False
        curl_payload.pop("stream_options", None)
        request_bytes = json.dumps(curl_payload, ensure_ascii=False).encode("utf-8")
        status_marker = "\n__Z_SCOPE_HTTP_STATUS__:"
        timeout_seconds = max(float(self.timeout) * 3.0, 60.0) if self.timeout is not None else None
        token = current_cancellation_token()
        if token is not None:
            token.raise_if_cancelled()
            remaining = token.remaining_seconds()
            if remaining is not None:
                timeout_seconds = (
                    max(1.0, remaining)
                    if timeout_seconds is None
                    else max(1.0, min(timeout_seconds, remaining))
                )
        config_path = self._write_curl_config(
            url=url,
            timeout_seconds=timeout_seconds,
            status_marker=status_marker,
            api_key=api_key,
        )
        command_config_path = self._curl_command_path(config_path, curl_bin)
        command = [curl_bin, "--config", command_config_path]
        try:
            with subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as proc:
                pending_input: Optional[bytes] = request_bytes
                try:
                    while True:
                        if token is not None:
                            token.raise_if_cancelled()
                        try:
                            stdout_bytes, _stderr_bytes = proc.communicate(
                                input=pending_input, timeout=0.2
                            )
                            break
                        except subprocess.TimeoutExpired:
                            # communicate retains partially written stdin and
                            # collected output; only supply input on its first call.
                            pending_input = None
                    if token is not None:
                        token.raise_if_cancelled()
                except BaseException:
                    if proc.poll() is None:
                        proc.kill()
                    proc.communicate()
                    raise
                returncode = proc.returncode
        finally:
            try:
                os.unlink(config_path)
            except OSError:
                logger.debug("Failed to remove temporary curl config", exc_info=True)
        stdout = stdout_bytes.decode("utf-8", errors="replace")
        if returncode == 28:
            raise requests.exceptions.Timeout("curl request timed out")
        if status_marker not in stdout:
            raise RuntimeError(f"curl transport did not return an HTTP status (exit {returncode})")
        body, raw_status = stdout.rsplit(status_marker, 1)
        try:
            status = int(raw_status.strip()[-3:])
        except ValueError as exc:
            raise RuntimeError("curl transport returned invalid HTTP status") from exc
        if returncode != 0:
            raise RuntimeError(f"curl transport failed (exit {returncode})")
        if status != 200:
            body = self._redact_credentials(body)
            summary = self._provider_error_summary(status, body)
            if status == 400 and summary == "HTTP 400: context length exceeded":
                raise ProviderContextError(summary)
            if 400 <= status < 500:
                # curl_payload has stream_options stripped and stream=False, so
                # the summary reflects the curl-transport wire shape.
                self._log_http_4xx_diagnostics(
                    model=str(payload.get("model") or ""),
                    base_url=url,
                    status=status,
                    response_body=body,
                    payload=curl_payload,
                )
            if status in (400, 422):
                raise ProviderParameterError(summary, body, status)
            _TransientHTTPError.raise_if_transient(status, summary)
            raise RuntimeError(summary)
        try:
            data = json.loads(body)
        except json.JSONDecodeError as exc:
            raise RuntimeError("curl transport returned non-JSON response") from exc
        choices = data.get("choices") or []
        if not choices:
            raise RuntimeError("curl transport response missing choices")
        choice = choices[0] if isinstance(choices[0], dict) else {}
        message = choice.get("message") or {}
        if not isinstance(message, dict):
            message = {"role": "assistant", "content": str(message)}
        message.setdefault("role", "assistant")
        message.setdefault("content", "")
        finish_reason = choice.get("finish_reason")
        validate_assistant_message(message, finish_reason)
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        return message, str(finish_reason), dict(usage)

    def _write_curl_config(
        self,
        *,
        url: str,
        timeout_seconds: Optional[float],
        status_marker: str,
        api_key: str,
    ) -> str:
        fd, path = tempfile.mkstemp(prefix="zscope-curl-", suffix=".cfg")
        auth_header = f"Authorization: Bearer {api_key}"
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("silent\n")
            handle.write("show-error\n")
            handle.write("http1.1\n")
            handle.write('request = "POST"\n')
            handle.write(f"url = {self._curl_config_quote(url)}\n")
            handle.write(f"header = {self._curl_config_quote(auth_header)}\n")
            handle.write('header = "Content-Type: application/json"\n')
            handle.write('data-binary = "@-"\n')
            if timeout_seconds is not None:
                handle.write(f'max-time = "{int(timeout_seconds)}"\n')
            handle.write(f"write-out = {self._curl_config_quote(status_marker + '%{http_code}')}\n")
        return path

    @staticmethod
    def _curl_config_quote(value: str) -> str:
        escaped = (
            value.replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("\r", "\\r")
            .replace("\n", "\\n")
            .replace("\t", "\\t")
        )
        return f'"{escaped}"'

    @staticmethod
    def _curl_command_path(path: str, curl_bin: str) -> str:
        if os.name != "posix" or not curl_bin.lower().endswith(".exe"):
            return path
        try:
            converted = subprocess.run(
                ["wslpath", "-w", path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        except OSError:
            return path
        if converted.returncode != 0:
            return path
        windows_path = converted.stdout.decode("utf-8", errors="replace").strip()
        return windows_path or path

    def _curl_executable(self) -> str:
        if self._curl_bin:
            return self._curl_bin
        for candidate in ("curl.exe", "curl"):
            resolved = shutil.which(candidate)
            if resolved:
                return resolved
        raise RuntimeError(
            "Z_SCOPE_LLM_TRANSPORT=curl was requested, but no curl executable was found. "
            "Set Z_SCOPE_CURL_BIN to an explicit curl path."
        )

    def _assemble_chat_response(self, response: requests.Response) -> tuple[Dict[str, Any], str]:
        """Assemble either SSE chunks or a plain JSON chat completion response."""
        message, finish_reason, _usage = self._assemble_chat_response_with_usage(response)
        return message, finish_reason

    def _assemble_chat_response_with_usage(
        self,
        response: requests.Response,
    ) -> tuple[Dict[str, Any], str, Dict[str, Any]]:
        """Assemble a response and retain only provider token-accounting fields."""

        content_pieces: List[str] = []
        reasoning_pieces: List[str] = []
        tool_calls_map: Dict[Any, Dict[str, Any]] = {}
        finish_reason = "stop"
        saw_finish_reason = False
        provider_usage: Dict[str, Any] = {}

        # A stream that continues to yield valid provider chunks is healthy.
        # Do not turn request elapsed time into a local analysis budget; the
        # HTTP read timeout and idle-valid-chunk guard still detect a stalled
        # or unavailable service.
        stream_deadline = None
        for chunk in self._iter_chat_chunks(
            response,
            max_stream_seconds=stream_deadline,
            max_idle_valid_chunk_seconds=self.timeout,
        ):
            if "error" in chunk:
                raise requests.exceptions.ChunkedEncodingError("Provider stream returned an error")
            chunk_usage = chunk.get("usage")
            if isinstance(chunk_usage, dict):
                provider_usage.update(chunk_usage)
            choices = chunk.get("choices", [])
            if not choices:
                continue
            if saw_finish_reason:
                raise ChatProtocolError("Chat content arrived after the completed turn")

            choice = choices[0]
            message_delta = choice.get("delta")
            if not isinstance(message_delta, dict) or not message_delta:
                message_delta = choice.get("message", {})
            if not isinstance(message_delta, dict):
                message_delta = {}

            content = message_delta.get("content")
            if content:
                content_pieces.append(str(content))

            reasoning = message_delta.get("reasoning_content") or message_delta.get("reasoning")
            if reasoning:
                reasoning_pieces.append(str(reasoning))

            tool_calls = message_delta.get("tool_calls")
            if tool_calls is not None:
                if not isinstance(tool_calls, list):
                    raise ChatProtocolError("Invalid streamed tool call list")
                for fallback_index, tool_call in enumerate(tool_calls):
                    if not isinstance(tool_call, dict):
                        raise ChatProtocolError("Invalid streamed tool call envelope")
                    self._merge_tool_call(tool_calls_map, tool_call, fallback_index)

            if choice.get("finish_reason"):
                finish_reason = choice["finish_reason"]
                saw_finish_reason = True

        if not saw_finish_reason:
            raise requests.exceptions.ChunkedEncodingError(
                "Chat completion stream ended without a finish_reason (stream truncated)"
            )

        assembled_message: Dict[str, Any] = {"role": "assistant"}
        if content_pieces:
            assembled_message["content"] = "".join(content_pieces)
        if tool_calls_map:
            assembled_message["tool_calls"] = [
                {field: value for field, value in tool_calls_map[key].items() if field != "index"}
                for key in sorted(tool_calls_map.keys())
            ]
            assembled_message.setdefault("content", "")
        else:
            assembled_message.setdefault("content", "")
        if reasoning_pieces:
            assembled_message["reasoning_content"] = "".join(reasoning_pieces)

        validate_assistant_message(assembled_message, finish_reason)
        return assembled_message, finish_reason, provider_usage

    @staticmethod
    def _iter_chat_chunks(
        response: requests.Response,
        *,
        max_stream_seconds: Optional[float] = None,
        max_idle_valid_chunk_seconds: Optional[float] = None,
    ) -> Iterable[Dict[str, Any]]:
        if "application/json" in getattr(response, "headers", {}).get("Content-Type", ""):
            data = response.json()
            if not isinstance(data, dict):
                raise requests.exceptions.ChunkedEncodingError("Invalid chat JSON response")
            yield data
            return
        decoder = ChatChunkDecoder()
        stream_started_at = time.monotonic()
        last_valid_chunk_at = stream_started_at
        for line in response.iter_lines():
            token = current_cancellation_token()
            if token is not None:
                token.raise_if_cancelled()
            now = time.monotonic()
            if max_stream_seconds is not None and now - stream_started_at > max_stream_seconds:
                raise TimeoutError(f"Chat completion stream exceeded {max_stream_seconds:.0f}s")
            if (
                max_idle_valid_chunk_seconds is not None
                and now - last_valid_chunk_at > max_idle_valid_chunk_seconds
            ):
                raise TimeoutError(
                    "Chat completion stream did not yield a valid JSON chunk "
                    f"for {max_idle_valid_chunk_seconds:.0f}s"
                )
            decoded_line = line.decode("utf-8") if isinstance(line, bytes) else str(line)
            chunk = decoder.feed(decoded_line)
            if chunk is not None:
                last_valid_chunk_at = time.monotonic()
                yield chunk
            if decoder.done:
                return
        decoder.finish()

    @staticmethod
    def _merge_tool_call(
        tool_calls_map: Dict[Any, Dict[str, Any]],
        tool_call: Dict[str, Any],
        fallback_index: int,
    ) -> None:
        idx = tool_call.get("index", fallback_index)
        if isinstance(idx, bool) or not isinstance(idx, int) or idx < 0:
            raise ChatProtocolError("Invalid streamed tool call index")
        existing = tool_calls_map.setdefault(idx, {})

        if tool_call.get("type") is not None:
            if tool_call["type"] != "function":
                raise ChatProtocolError("Invalid streamed tool call type")
            existing["type"] = tool_call["type"]
        identifier = tool_call.get("id")
        if identifier is not None:
            if not isinstance(identifier, str):
                raise ChatProtocolError("Invalid streamed tool call id")
            existing["id"] = existing.get("id", "") + identifier

        function_delta = tool_call.get("function")
        if function_delta is not None:
            if not isinstance(function_delta, dict):
                raise ChatProtocolError("Invalid streamed tool call function")
            function = existing.setdefault("function", {})
            for field in ("name", "arguments"):
                fragment = function_delta.get(field)
                if fragment is not None:
                    if not isinstance(fragment, str):
                        raise ChatProtocolError(f"Invalid streamed tool call {field}")
                    function[field] = function.get(field, "") + fragment

    def _get_combined_content(self, conversation: List[Dict[str, Any]]) -> str:
        """Helper to combine all assistant generated text in case an auto-continue loop happened"""
        content_chunks = []
        for msg in conversation:
            if msg.get("role") == "assistant" and msg.get("content"):
                content_chunks.append(msg.get("content", ""))
        return "".join(content_chunks)

    # Code points whose characters tokenize at roughly one token per 1-1.5
    # characters on mainstream BPE tokenizers, versus ~3.8 chars/token for
    # ASCII-heavy text.  CJK is counted separately so the estimate does not
    # silently undercount context size for Chinese-heavy prompts.
    _CJK_TOKEN_CHARS_PER_TOKEN = 1.5
    _ASCII_TOKEN_CHARS_PER_TOKEN = 3.8
    _CJK_CHAR_RE = re.compile(
        "[\u3000-\u303f\u3040-\u30ff\u3130-\u318f\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uff00-\uffef]"
    )

    @classmethod
    def estimate_tokens(cls, conversation: List[Dict[str, Any]]) -> int:
        """Estimate the total token count of a conversation.

        Uses a simple heuristic: ~1.5 chars per token for CJK characters and
        ~3.8 chars per token for the rest. This avoids a tiktoken dependency.
        """
        cjk_chars = 0
        other_chars = 0
        for msg in _without_image_urls(conversation):
            content = msg.get("content") or ""
            if isinstance(content, list):
                content = json.dumps(content, ensure_ascii=False)
            if isinstance(content, str):
                cjk_chars += len(cls._CJK_CHAR_RE.findall(content))
                other_chars += len(content)
            # Count tool call arguments as part of the context
            for tc in msg.get("tool_calls", []):
                args = tc.get("function", {}).get("arguments", "")
                if isinstance(args, str):
                    cjk_chars += len(cls._CJK_CHAR_RE.findall(args))
                    other_chars += len(args)
            # Count reasoning_content if present (e.g. DeepSeek R1)
            rc = msg.get("reasoning_content") or ""
            if isinstance(rc, str):
                cjk_chars += len(cls._CJK_CHAR_RE.findall(rc))
                other_chars += len(rc)
        other_chars -= cjk_chars
        estimate = cjk_chars / cls._CJK_TOKEN_CHARS_PER_TOKEN + (
            other_chars / cls._ASCII_TOKEN_CHARS_PER_TOKEN
        )
        return int(estimate)

    def _prepare_messages_for_model(
        self,
        conversation: List[Dict[str, Any]],
        *,
        model: Optional[str] = None,
        tools: Optional[List[Dict[str, Any]]] = None,
        response_format: Optional[Dict[str, Any]] = None,
        max_tokens: Optional[int] = None,
        preserve_reasoning_metadata: bool = True,
        preserve_latest_reasoning_metadata: bool = False,
        input_limit: Optional[int] = None,
        context_window_override: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        projected = self._project_messages_for_model(
            conversation,
            preserve_reasoning_metadata=preserve_reasoning_metadata,
            preserve_latest_reasoning_metadata=preserve_latest_reasoning_metadata,
        )
        selected_model = model or (self.models[0] if self.models else "")
        window = (
            context_window_override
            if context_window_override is not None
            else self.model_context_windows.get(selected_model, self.context_window)
        )
        fitted = fit_context(
            projected,
            window=window,
            output_tokens=max_tokens or self.max_tokens,
            estimate=lambda rows: self._estimate_request_prompt_tokens(
                rows, tools=tools, response_format=response_format
            ),
            input_limit=input_limit,
        )
        if fitted != projected:
            logger.info("Projected tool text to fit model context window=%d", window)
        return fitted

    def _project_messages_for_model(
        self,
        conversation: List[Dict[str, Any]],
        *,
        preserve_reasoning_metadata: bool = True,
        preserve_latest_reasoning_metadata: bool = False,
    ) -> List[Dict[str, Any]]:
        """Apply provider reasoning policy without changing the authoritative transcript.

        Window enforcement runs at the HTTP boundary, against the selected model
        and actual wire schemas (including strict conversion and model fallback).
        """
        latest_assistant_index = next(
            (
                i
                for i in range(len(conversation) - 1, -1, -1)
                if conversation[i].get("role") == "assistant"
            ),
            None,
        )
        projected = []
        for index, message in enumerate(conversation):
            copied = self._copy_message_for_model(message)
            if (
                message.get("role") == "assistant"
                and not preserve_reasoning_metadata
                and not (preserve_latest_reasoning_metadata and index == latest_assistant_index)
            ):
                copied.pop("reasoning_content", None)
            projected.append(copied)
        return projected

    @staticmethod
    def _copy_message_for_model(message: Dict[str, Any]) -> Dict[str, Any]:
        copied = dict(message)
        if isinstance(message.get("tool_calls"), list):
            copied["tool_calls"] = [
                (
                    {
                        **tool_call,
                        "function": dict(tool_call.get("function") or {}),
                    }
                    if isinstance(tool_call, dict)
                    else tool_call
                )
                for tool_call in message.get("tool_calls", [])
            ]
        return copied

    def _compact_tool_result_content(self, content: str, tool_call_id: str) -> str:
        return compact_tool_result(content, tool_call_id)

    @staticmethod
    def _truncate_text(value: str, limit: int) -> str:
        if len(value) <= limit:
            return value
        omitted = len(value) - limit
        head = max(0, limit - 48)
        return f"{value[:head]}...[truncated {omitted} chars]"

    @complete_session_lifecycle
    def run_conversation_with_tools(
        self,
        messages: List[Dict[str, Any]],
        tools_schema: List[Dict[str, Any]],
        tool_executor: Callable[[str, Dict[str, Any]], Dict[str, Any]],
        max_iterations: int = 50,
        trace_agent: Optional[str] = None,
        trace_label: Optional[str] = None,
        max_identical_tool_calls: int = 2,
        terminal_tool_name: Optional[str] = None,
        terminal_tool_handler: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        terminal_tool_validator: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        terminal_tool_required: bool = False,
        max_identical_invalid_terminal_calls: int = 3,
        max_invalid_terminal_calls: int = 5,
        preserve_reasoning_metadata: bool = True,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        terminal_tool_json_decoder: Optional[Callable[[str], Any]] = None,
        on_terminal_length_retry: Optional[Callable[[], None]] = None,
        terminal_length_retry_instruction: Optional[str] = None,
        on_terminal_json_retry: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        """
        Run a conversation loop with tool calling support.
        """
        conversation = messages.copy()
        iterations = 0
        tool_call_history: Dict[str, List[Dict[str, Any]]] = {}
        loop_guard_recovery: Optional[Dict[str, Any]] = None
        loop_guard_disabled_tools: Set[str] = set()
        cumulative_prompt_tokens = 0
        cumulative_completion_tokens = 0
        warned_low_iterations = False
        low_iteration_threshold = max(3, min(10, max_iterations // 10 or 1))
        last_finish_reason: Optional[str] = None
        last_provider_model: Optional[str] = None
        context_window_error: Optional[str] = None
        last_message: Dict[str, Any] = {}
        terminal_payload: Optional[Dict[str, Any]] = None
        terminal_tool_valid = False
        terminal_tool_call_count = 0
        terminal_invalid_call_count = 0
        terminal_failure_history: Dict[str, List[Dict[str, Any]]] = {}
        loop_guard_fired = False
        if terminal_tool_handler is None and terminal_tool_validator is not None:
            terminal_tool_handler = terminal_tool_validator
        conversation_started_monotonic = time.monotonic()
        recorder = get_conversation_recorder()
        trace_session = (
            recorder.begin_session(
                trace_agent or "unknown_agent",
                trace_label,
                tools_schema_hash=self._tools_schema_hash(tools_schema),
            )
            if recorder
            else None
        )

        def _record_session_end_traced(
            final_iterations: int,
            final_tokens: int,
            *,
            truncated: bool,
            finish_reason_value: Optional[str],
            terminal_valid: Optional[bool],
        ) -> None:
            if not (recorder and trace_session):
                return
            recorder.record_session_end(
                trace_session,
                final_iterations,
                final_tokens,
                truncated=truncated,
                cumulative_prompt_tokens=cumulative_prompt_tokens,
                cumulative_completion_tokens=cumulative_completion_tokens,
                cumulative_total_tokens=cumulative_prompt_tokens + cumulative_completion_tokens,
                wall_seconds=max(0.0, time.monotonic() - conversation_started_monotonic),
                finish_reason=finish_reason_value,
                loop_guard_triggered=loop_guard_fired or None,
                terminal_tool_valid=terminal_valid,
            )

        # A final bookkeeping call may bind evidence already read by a validator.
        # It earns one submission-only reply, never another code or network query.
        submission_only = False
        terminal_repair = ""
        terminal_retry_error = ""
        while iterations < max_iterations:
            token = current_cancellation_token()
            if token is not None:
                token.raise_if_cancelled()
            iterations += 1
            remaining_after_this = max_iterations - iterations
            max_iteration_final = iterations >= max_iterations
            executor_requested_final = False
            start_tool_iteration = getattr(
                tool_executor,
                "_zscope_start_iteration",
                None,
            )
            if callable(start_tool_iteration):
                try:
                    executor_requested_final = bool(start_tool_iteration(iterations))
                except Exception as exc:
                    logger.warning(
                        "Tool executor iteration guard failed; forcing final synthesis: %s",
                        exc,
                    )
                    executor_requested_final = True
            force_no_tool_final = executor_requested_final
            final_iteration = max_iteration_final or force_no_tool_final or submission_only
            final_fact_tool = (
                "" if submission_only else getattr(tool_executor, "final_fact_tool", "")
            )
            if max_iteration_final:
                final_instruction = (
                    f"This is the final allowed iteration ({iterations}/{max_iterations}). "
                    "Tool use is now disabled. Produce the best final answer from the current "
                    "conversation context. If the expected output is JSON, output valid JSON now. "
                    "Do not ask for more tools or more turns."
                )
                if terminal_tool_name:
                    final_instruction = (
                        f"This is the final allowed iteration ({iterations}/{max_iterations}). "
                        "Regular tool use is now disabled. Submit the required final result by "
                        f"calling {terminal_tool_name}; do not ask for more tools or more turns."
                    )
                if final_fact_tool:
                    final_instruction += (
                        f" You may first bind existing evidence using {final_fact_tool}."
                    )
                if not terminal_repair:
                    conversation.append({"role": "user", "content": final_instruction})
                self._record_control_event(
                    trace_session,
                    iterations,
                    "final_instruction",
                    {
                        "iteration": iterations,
                        "max_iterations": max_iterations,
                        "terminal_tool_name": terminal_tool_name,
                    },
                )
            elif force_no_tool_final:
                self._record_control_event(trace_session, iterations, "forced_final_by_executor")
            elif not warned_low_iterations and remaining_after_this <= low_iteration_threshold:
                warned_low_iterations = True
                conversation.append(
                    {
                        "role": "user",
                        "content": (
                            f"Iteration budget warning: after this turn only {remaining_after_this} "
                            f"of {max_iterations} iterations remain. Stop expanding the search unless "
                            "a missing fact is essential; prefer synthesizing the final result from "
                            "the evidence already in this conversation."
                        ),
                    }
                )
                self._record_control_event(
                    trace_session,
                    iterations,
                    "low_iteration_warning",
                    {
                        "remaining_after_this": remaining_after_this,
                        "max_iterations": max_iterations,
                    },
                )

            model_conversation = self._project_messages_for_model(
                conversation,
                preserve_reasoning_metadata=(
                    preserve_reasoning_metadata and not terminal_repair
                ),
                preserve_latest_reasoning_metadata=(
                    last_finish_reason == "length" and not terminal_repair
                ),
            )
            project_investigation = getattr(tool_executor, "project_investigation_messages", None)
            if callable(project_investigation):
                project_investigation(
                    model_conversation,
                    spent_tokens=cumulative_prompt_tokens + cumulative_completion_tokens,
                    final_iteration=final_iteration,
                )
            ctx_tokens = self.estimate_tokens(model_conversation)
            raw_ctx_tokens = self.estimate_tokens(conversation)
            logger.info(
                "Conversation iteration %s/%s | pre-window context ≈%s tokens (raw ≈%s)",
                iterations,
                max_iterations,
                f"{ctx_tokens:,}",
                f"{raw_ctx_tokens:,}",
            )

            # Call LLM
            request_tools = (
                None
                if final_iteration
                else [
                    schema
                    for schema in tools_schema
                    if not (
                        isinstance(schema, dict)
                        and isinstance(schema.get("function"), dict)
                        and schema["function"].get("name") in loop_guard_disabled_tools
                        and schema["function"].get("name") != terminal_tool_name
                    )
                ]
            )
            if final_iteration and terminal_tool_name:
                terminal_schemas = [
                    schema
                    for schema in tools_schema
                    if isinstance(schema, dict)
                    and isinstance(schema.get("function"), dict)
                    and schema["function"].get("name") in {terminal_tool_name, final_fact_tool}
                ]
                request_tools = terminal_schemas or None
            completion_kwargs: Dict[str, Any] = {
                "tools": request_tools,
                "trace_agent": trace_agent,
                "trace_label": trace_label,
                "trace_iteration": iterations,
                "trace_session": trace_session,
            }
            if max_tokens is not None:
                completion_kwargs["max_tokens"] = max_tokens
            if temperature is not None:
                completion_kwargs["temperature"] = temperature
            if terminal_repair:
                completion_kwargs.update(
                    thinking={"type": "disabled"},
                    tool_choice="required",
                    trace_label=f"{trace_label or ''}; {terminal_repair}_retry=1; repair=true",
                )
            try:
                response = self.chat_completion(model_conversation, **completion_kwargs)
            except ContextWindowExceeded as exc:
                # Keep all collected evidence and paired messages for the owner;
                # this is an incomplete investigation, never a terminal verdict.
                last_finish_reason = "context_window_exceeded"
                context_window_error = str(exc)
                break
            except CancellationError:
                raise
            except Exception as exc:
                if not terminal_repair:
                    raise
                # Retain the successful investigation turns and their usage.
                last_finish_reason = "error"
                terminal_retry_error = type(exc).__name__
                break

            # Extract assistant message
            choice = response.get("choices", [{}])[0]
            message = choice.get("message", {})
            finish_reason = choice.get("finish_reason")
            validate_assistant_message(message, finish_reason)
            if token is not None:
                token.raise_if_cancelled()
            provider_model = response.get("model") or (self.models[0] if self.models else None)
            last_finish_reason = finish_reason
            last_provider_model = provider_model
            last_message = message
            prompt_tokens, completion_tokens = self._response_token_usage(
                response,
                model_conversation,
                message,
            )
            cumulative_prompt_tokens += prompt_tokens
            cumulative_completion_tokens += completion_tokens

            # Add assistant message to conversation
            conversation.append(message)
            assistant_message_index = len(conversation)

            if terminal_repair and (
                finish_reason == "length" or not message.get("tool_calls")
            ):
                # This turn is submission-only. Never extract a decision from prose.
                break

            # Some compatible providers return finish_reason=stop even when
            # the message carries tool_calls or XML-style invoke tags.
            if finish_reason == "stop" and not message.get("tool_calls"):
                # A complete public JSON decision goes through the same validator as a tool call.
                public_text = message.get("content")
                if terminal_tool_json_decoder and terminal_tool_handler and isinstance(public_text, str):
                    try:
                        public_result = terminal_tool_json_decoder(public_text)
                    except (ValueError, RecursionError):
                        public_result = None
                    if isinstance(public_result, dict):
                        checked = terminal_tool_handler(public_result)
                        if checked.get("valid"):
                            terminal_payload = public_result
                            terminal_tool_valid = True
                if terminal_tool_required and not terminal_tool_valid and iterations < max_iterations:
                    conversation.append(
                        {
                            "role": "user",
                            "content": (
                                "Do not return prose. Complete the evidence review and submit the "
                                f"final result by calling {terminal_tool_name}."
                            ),
                        }
                    )
                    self._record_control_event(
                        trace_session,
                        iterations,
                        "terminal_prose_reprompt",
                        {"reason": "no_terminal_call"},
                    )
                    continue
                content = self._get_combined_content(conversation)
                final_tokens = self.estimate_tokens(
                    self._project_messages_for_model(
                        conversation,
                        preserve_reasoning_metadata=preserve_reasoning_metadata,
                    )
                )
                logger.info(
                    f"Conversation complete: {iterations} iterations, final context ≈ {final_tokens:,} tokens"
                )
                _record_session_end_traced(
                    iterations,
                    final_tokens,
                    truncated=False,
                    finish_reason_value=finish_reason,
                    terminal_valid=terminal_tool_valid,
                )
                result_payload = {
                    "content": content,
                    "conversation": conversation,
                    "iterations": iterations,
                    "context_tokens": final_tokens,
                    "api_call_count": iterations,
                    "cumulative_prompt_tokens": cumulative_prompt_tokens,
                    "cumulative_completion_tokens": cumulative_completion_tokens,
                    "cumulative_total_tokens": cumulative_prompt_tokens
                    + cumulative_completion_tokens,
                    "tool_call_count": self._count_tool_result_messages(conversation),
                    "finish_reason": finish_reason,
                    "provider_model": provider_model,
                    "last_assistant_preview": self._assistant_preview(message),
                    "terminal_tool_payload": terminal_payload,
                    "terminal_tool_name": terminal_tool_name,
                    "terminal_tool_valid": terminal_tool_valid,
                    "terminal_tool_call_count": terminal_tool_call_count,
                    "terminal_invalid_call_count": terminal_invalid_call_count,
                }
                if loop_guard_recovery:
                    result_payload.update(
                        {
                            "loop_guard_triggered": True,
                            "loop_guard_recovered": True,
                            "repeated_tool_call": loop_guard_recovery,
                        }
                    )
                return result_payload

            if finish_reason == "length":
                if (
                    terminal_tool_name
                    and on_terminal_length_retry is not None
                    and not terminal_repair
                    and (final_iteration or message.get("tool_calls"))
                ):
                    # Keep completed tool exchanges. A partial assistant call has no
                    # paired tool result and must never be sent to the provider.
                    conversation.pop()
                    retry_instruction = (
                        terminal_length_retry_instruction
                        or (
                            f"The last output was truncated. Call {terminal_tool_name} once "
                            "with a concise decision using the evidence already collected. "
                            "If it is insufficient, return uncertain."
                        )
                    )
                    conversation.append({"role": "user", "content": retry_instruction})
                    on_terminal_length_retry()
                    self._record_control_event(trace_session, iterations, "terminal_length_retry")
                    terminal_repair = "length"
                    submission_only = True
                    max_iterations = iterations + 1
                    continue
                if message.get("tool_calls"):
                    # A truncated call is neither executable nor a valid
                    # assistant/tool exchange to replay to a strict provider.
                    # Let the owning agent perform its bounded output repair.
                    self._record_control_event(
                        trace_session,
                        iterations,
                        "truncated_tool_call",
                        {"finish_reason": "length"},
                    )
                    break
                logger.warning(
                    f"Model {self.models[0] if self.models else 'unknown'} output truncated! Prompting to continue..."
                )
                conversation.append({"role": "user", "content": "请继续"})
                self._record_control_event(
                    trace_session,
                    iterations,
                    "length_continuation",
                    {"finish_reason": "length"},
                )
                continue

            # Handle tool calls
            tool_calls = message.get("tool_calls", [])
            final_iteration_has_only_terminal = bool(
                terminal_tool_name
                and tool_calls
                and all(
                    isinstance(call, dict)
                    and isinstance(call.get("function"), dict)
                    and call["function"].get("name") == terminal_tool_name
                    for call in tool_calls
                )
            )
            if (
                final_iteration
                and final_fact_tool
                and tool_calls
                and all(
                    isinstance(call, dict)
                    and (call.get("function") or {}).get("name") == final_fact_tool
                    for call in tool_calls
                )
            ):
                submission_only = True
                if max_iteration_final:
                    max_iterations += 1
            elif final_iteration and tool_calls and not final_iteration_has_only_terminal:
                logger.warning(
                    "Model returned %d tool calls after tool use was disabled.",
                    len(tool_calls),
                )
                self._record_control_event(
                    trace_session,
                    iterations,
                    "final_iteration_tool_calls_rejected",
                    {"tool_call_count": len(tool_calls)},
                )
                final_tokens = self.estimate_tokens(
                    self._project_messages_for_model(
                        conversation,
                        preserve_reasoning_metadata=preserve_reasoning_metadata,
                    )
                )
                _record_session_end_traced(
                    iterations,
                    final_tokens,
                    truncated=max_iteration_final,
                    finish_reason_value=finish_reason,
                    terminal_valid=terminal_tool_valid,
                )
                result_payload = {
                    "content": self._get_combined_content(conversation),
                    "conversation": conversation,
                    "iterations": iterations,
                    "truncated": max_iteration_final,
                    "context_tokens": final_tokens,
                    "api_call_count": iterations,
                    "cumulative_prompt_tokens": cumulative_prompt_tokens,
                    "cumulative_completion_tokens": cumulative_completion_tokens,
                    "cumulative_total_tokens": cumulative_prompt_tokens
                    + cumulative_completion_tokens,
                    "tool_call_count": self._count_tool_result_messages(conversation),
                    "finish_reason": finish_reason,
                    "provider_model": provider_model,
                    "final_tool_call_after_tools_disabled": True,
                    "final_tool_call_without_json": True,
                    "final_tool_call_count": len(tool_calls),
                    "terminal_tool_payload": terminal_payload,
                    "terminal_tool_name": terminal_tool_name,
                    "terminal_tool_valid": terminal_tool_valid,
                    "terminal_tool_call_count": terminal_tool_call_count,
                    "terminal_invalid_call_count": terminal_invalid_call_count,
                    "last_assistant_preview": self._assistant_preview(message),
                }
                if loop_guard_recovery:
                    result_payload.update(
                        {
                            "loop_guard_triggered": True,
                            "loop_guard_recovered": False,
                            "repeated_tool_call": loop_guard_recovery,
                        }
                    )
                return result_payload

            # Text, including quoted XML examples, is never an executable
            # protocol envelope. Compatible providers must emit tool_calls.

            if not tool_calls:
                if terminal_tool_required and iterations < max_iterations:
                    conversation.append(
                        {
                            "role": "user",
                            "content": (
                                "A final tool call is required. Do not write a snapshot in prose or JSON; "
                                f"call {terminal_tool_name} exactly once with the complete payload."
                            ),
                        }
                    )
                    self._record_control_event(
                        trace_session,
                        iterations,
                        "terminal_prose_reprompt",
                        {"reason": "no_tool_calls"},
                    )
                    continue
                content = self._get_combined_content(conversation)
                final_tokens = self.estimate_tokens(
                    self._project_messages_for_model(
                        conversation,
                        preserve_reasoning_metadata=preserve_reasoning_metadata,
                    )
                )
                logger.info(
                    f"Conversation complete (no more tool calls): {iterations} iterations, final context ≈ {final_tokens:,} tokens"
                )
                _record_session_end_traced(
                    iterations,
                    final_tokens,
                    truncated=False,
                    finish_reason_value=finish_reason,
                    terminal_valid=terminal_tool_valid,
                )
                result_payload = {
                    "content": content,
                    "conversation": conversation,
                    "iterations": iterations,
                    "context_tokens": final_tokens,
                    "api_call_count": iterations,
                    "cumulative_prompt_tokens": cumulative_prompt_tokens,
                    "cumulative_completion_tokens": cumulative_completion_tokens,
                    "cumulative_total_tokens": cumulative_prompt_tokens
                    + cumulative_completion_tokens,
                    "tool_call_count": self._count_tool_result_messages(conversation),
                    "finish_reason": finish_reason,
                    "provider_model": provider_model,
                    "last_assistant_preview": self._assistant_preview(message),
                    "terminal_tool_payload": terminal_payload,
                    "terminal_tool_name": terminal_tool_name,
                    "terminal_tool_valid": terminal_tool_valid,
                    "terminal_tool_call_count": terminal_tool_call_count,
                    "terminal_invalid_call_count": terminal_invalid_call_count,
                }
                if loop_guard_recovery:
                    result_payload.update(
                        {
                            "loop_guard_triggered": True,
                            "loop_guard_recovered": True,
                            "repeated_tool_call": loop_guard_recovery,
                        }
                    )
                return result_payload

            # Execute each tool call
            loop_guard_tools_triggered_this_iteration: List[str] = []
            terminal_calls = []
            for candidate in tool_calls:
                candidate_function = (
                    candidate.get("function", {}) if isinstance(candidate, dict) else {}
                )
                if terminal_tool_name and candidate_function.get("name") == terminal_tool_name:
                    terminal_calls.append(candidate)

            if terminal_calls:
                terminal_tool_call_count += len(terminal_calls)
                mixed_calls = len(terminal_calls) != len(tool_calls)
                duplicate_calls = len(terminal_calls) > 1
                for terminal_call in terminal_calls:
                    if token is not None:
                        token.raise_if_cancelled()
                    terminal_id = terminal_call.get("id")
                    terminal_function = terminal_call.get("function", {})
                    raw_terminal_args = terminal_function.get("arguments", "{}")
                    syntax_error = ""
                    try:
                        terminal_args = (
                            terminal_tool_json_decoder(raw_terminal_args)
                            if terminal_tool_json_decoder is not None
                            and isinstance(raw_terminal_args, str)
                            else self._parse_tool_args(raw_terminal_args)
                        )
                        if not isinstance(terminal_args, dict):
                            raise ValueError("Terminal tool arguments must be a JSON object")
                        terminal_args = self._restore_portable_tool_args(
                            str(terminal_tool_name), terminal_args, tools_schema
                        )
                        terminal_function["arguments"] = json.dumps(
                            terminal_args, ensure_ascii=False
                        )
                    except CancellationError:
                        raise
                    except Exception as exc:
                        terminal_args = {}
                        terminal_function["arguments"] = json.dumps(terminal_args)
                        exc_text = str(exc)
                        if isinstance(exc, json.JSONDecodeError):
                            syntax_error = str(exc)
                    else:
                        exc_text = ""

                    validation: Dict[str, Any] = {"valid": True, "payload": terminal_args}
                    if exc_text:
                        validation = {"valid": False, "error": exc_text}
                    elif mixed_calls:
                        validation = {
                            "valid": False,
                            "error": "The terminal final tool cannot be combined with other tool calls; retry it alone.",
                        }
                    elif duplicate_calls:
                        validation = {
                            "valid": False,
                            "error": "Only one terminal final tool call is allowed in a conversation.",
                        }
                    elif terminal_tool_handler:
                        try:
                            handled = terminal_tool_handler(terminal_args)
                            if isinstance(handled, dict):
                                validation = handled
                            else:
                                validation = {"valid": bool(handled), "payload": terminal_args}
                        except CancellationError:
                            raise
                        except Exception as exc:
                            validation = {"valid": False, "error": str(exc)}

                    if validation.get("valid"):
                        terminal_payload = validation.get("payload", terminal_args)
                        terminal_tool_valid = True
                        if recorder and trace_session:
                            recorder.record_terminal_tool(
                                trace_session,
                                iterations,
                                terminal_tool_name,
                                terminal_args,
                                True,
                                tool_call_id=terminal_id,
                            )
                        final_tokens = self.estimate_tokens(
                            self._project_messages_for_model(
                                conversation,
                                preserve_reasoning_metadata=preserve_reasoning_metadata,
                            )
                        )
                        _record_session_end_traced(
                            iterations,
                            final_tokens,
                            truncated=False,
                            finish_reason_value=finish_reason,
                            terminal_valid=terminal_tool_valid,
                        )
                        return {
                            "content": str(message.get("content") or ""),
                            "conversation": conversation,
                            "message": message,
                            "terminal_tool_payload": terminal_payload,
                            "terminal_tool_name": terminal_tool_name,
                            "terminal_tool_valid": True,
                            "terminal_tool_call_count": terminal_tool_call_count,
                            "terminal_invalid_call_count": terminal_invalid_call_count,
                            "iterations": iterations,
                            "context_tokens": final_tokens,
                            "api_call_count": iterations,
                            "cumulative_prompt_tokens": cumulative_prompt_tokens,
                            "cumulative_completion_tokens": cumulative_completion_tokens,
                            "cumulative_total_tokens": cumulative_prompt_tokens
                            + cumulative_completion_tokens,
                            "tool_call_count": self._count_tool_result_messages(conversation),
                            "final_tool_call_count": terminal_tool_call_count,
                            "finish_reason": finish_reason,
                            "provider_model": provider_model,
                            "last_assistant_preview": self._assistant_preview(message),
                        }

                    validation_error = str(
                        validation.get("error") or "Invalid terminal tool payload."
                    )
                    error_result = {
                        "success": False,
                        "terminal_tool": terminal_tool_name,
                        "terminal_tool_valid": False,
                        "error": validation_error,
                    }
                    if "missing_fact_kinds" in validation:
                        error_result["missing_fact_kinds"] = validation["missing_fact_kinds"]
                    conversation.append(
                        {
                            "role": "tool",
                            "tool_call_id": terminal_id,
                            "terminal_tool_result": True,
                            "content": json.dumps(error_result, ensure_ascii=False),
                        }
                    )
                    if recorder and trace_session:
                        recorder.record_terminal_tool(
                            trace_session,
                            iterations,
                            terminal_tool_name,
                            terminal_args,
                            False,
                            validation_error,
                            tool_call_id=terminal_id,
                        )
                    terminal_invalid_call_count += 1
                    if (syntax_error and max_iteration_final and not terminal_repair
                            and not mixed_calls and not duplicate_calls and on_terminal_json_retry):
                        # The invalid call and its tool reply have already been audited.
                        # Keep paired evidence exchanges and spend the single submission reserve.
                        del conversation[assistant_message_index - 1:]
                        conversation.append({"role": "user", "content": (
                            f"JSON parse error: {syntax_error}. Submit valid {terminal_tool_name} "
                            "arguments using only evidence already collected."
                        )})
                        on_terminal_json_retry(syntax_error)
                        self._record_control_event(trace_session, iterations, "terminal_json_retry")
                        terminal_repair = "json"
                        submission_only = True
                        max_iterations = iterations + 1
                        break
                    failure_signature = self._terminal_failure_signature(
                        terminal_tool_name,
                        terminal_args,
                        raw_arguments=raw_terminal_args,
                        parse_failed=bool(exc_text),
                        error=validation_error,
                    )
                    failure_record = {
                        "iteration": iterations,
                        "tool_call_id": terminal_id,
                        "arguments": raw_terminal_args if exc_text else terminal_args,
                        "error": error_result["error"],
                    }
                    identical_failures = terminal_failure_history.setdefault(
                        failure_signature,
                        [],
                    )
                    identical_failures.append(failure_record)

                    guard_reason: Optional[str] = None
                    if (
                        max_identical_invalid_terminal_calls > 0
                        and len(identical_failures) >= max_identical_invalid_terminal_calls
                    ):
                        guard_reason = "identical_invalid_terminal_call_limit"
                    elif (
                        max_invalid_terminal_calls > 0
                        and terminal_invalid_call_count >= max_invalid_terminal_calls
                    ):
                        guard_reason = "invalid_terminal_call_limit"

                    if guard_reason:
                        repeated_terminal_tool_call = None
                        if guard_reason == "identical_invalid_terminal_call_limit":
                            repeated_terminal_tool_call = {
                                "tool": terminal_tool_name,
                                "arguments": failure_record["arguments"],
                                "error": error_result["error"],
                                "repeat_count": len(identical_failures),
                                "first_seen": identical_failures[0],
                                "latest_seen": identical_failures[-1],
                            }
                        final_tokens = self.estimate_tokens(
                            self._project_messages_for_model(
                                conversation,
                                preserve_reasoning_metadata=preserve_reasoning_metadata,
                            )
                        )
                        logger.warning(
                            "Terminal tool loop guard triggered tool=%s reason=%s "
                            "invalid_calls=%d identical_failures=%d",
                            terminal_tool_name,
                            guard_reason,
                            terminal_invalid_call_count,
                            len(identical_failures),
                        )
                        loop_guard_fired = True
                        self._record_loop_guard_event(
                            trace_session,
                            iterations,
                            tool=terminal_tool_name,
                            repeat_count=len(identical_failures),
                            reason=guard_reason,
                            scope="terminal",
                        )
                        _record_session_end_traced(
                            iterations,
                            final_tokens,
                            truncated=False,
                            finish_reason_value=finish_reason,
                            terminal_valid=terminal_tool_valid,
                        )
                        result_payload = {
                            "content": str(message.get("content") or ""),
                            "conversation": conversation,
                            "message": message,
                            "iterations": iterations,
                            "truncated": False,
                            "context_tokens": final_tokens,
                            "api_call_count": iterations,
                            "cumulative_prompt_tokens": cumulative_prompt_tokens,
                            "cumulative_completion_tokens": cumulative_completion_tokens,
                            "cumulative_total_tokens": cumulative_prompt_tokens
                            + cumulative_completion_tokens,
                            "tool_call_count": self._count_tool_result_messages(conversation),
                            "finish_reason": finish_reason,
                            "provider_model": provider_model,
                            "final_tool_call_count": terminal_tool_call_count,
                            "last_assistant_preview": self._assistant_preview(message),
                            "terminal_tool_payload": terminal_payload,
                            "terminal_tool_name": terminal_tool_name,
                            "terminal_tool_valid": False,
                            "terminal_tool_call_count": terminal_tool_call_count,
                            "terminal_invalid_call_count": terminal_invalid_call_count,
                            "terminal_loop_guard_triggered": True,
                            "terminal_loop_guard_reason": guard_reason,
                        }
                        if repeated_terminal_tool_call is not None:
                            result_payload["repeated_terminal_tool_call"] = (
                                repeated_terminal_tool_call
                            )
                        return result_payload
                tool_calls = [call for call in tool_calls if call not in terminal_calls]

            for tool_call in tool_calls:
                if token is not None:
                    token.raise_if_cancelled()
                tool_id = tool_call.get("id")
                function = tool_call.get("function", {})
                func_name = function.get("name")
                func_args_str = function.get("arguments", "{}")

                logger.info(f"Tool call: {func_name}")

                tool_started = time.monotonic()
                func_args: Dict[str, Any] = {}
                try:
                    func_args = self._parse_tool_args(func_args_str)
                    func_args = self._restore_portable_tool_args(
                        str(func_name or ""),
                        func_args,
                        tools_schema,
                    )

                    # VERY IMPORTANT: Re-serialize the corrected dict back into the conversation history
                    # so that strict upstreams like GLM-4/5 do not throw 400 Bad Request on "Expecting ','"
                    function["arguments"] = json.dumps(func_args, ensure_ascii=False)
                    if recorder and trace_session:
                        recorder.record_tool_call(
                            trace_session,
                            iterations,
                            func_name,
                            func_args,
                            tool_call_id=tool_id,
                        )

                    signature = self._tool_call_signature(func_name, func_args)
                    previous_calls = tool_call_history.get(signature, [])
                    repeat_notice = self._build_repeat_tool_notice(
                        func_name,
                        func_args,
                        tool_id,
                        previous_calls,
                    )
                    if func_name in loop_guard_disabled_tools:
                        repeated_call_count = len(previous_calls) + 1
                        result = {
                            "success": False,
                            "error": (
                                "This tool was disabled by the loop guard after a repeated "
                                "call. Use another available tool or produce the final answer."
                            ),
                            "loop_guard_disabled_tool": True,
                            **repeat_notice,
                        }
                        logger.warning(
                            "Rejected call to tool disabled by loop guard: %s %s",
                            func_name,
                            func_args,
                        )
                    else:
                        set_tool_iteration = getattr(tool_executor, "_zscope_set_iteration", None)
                        if callable(set_tool_iteration):
                            set_tool_iteration(iterations)
                        if token is not None:
                            token.raise_if_cancelled()
                        # Only the executor can revalidate source/build/permission
                        # identity. Never replay evidence from the loop's history.
                        result = tool_executor(func_name, func_args)
                        if token is not None:
                            token.raise_if_cancelled()
                        previous_result = (
                            previous_calls[-1].get("result") if previous_calls else None
                        )
                        comparable = (
                            dict(previous_result)
                            if isinstance(previous_result, dict)
                            else previous_result
                        )
                        if isinstance(comparable, dict):
                            comparable.pop("repeat_call_warning", None)
                        if previous_calls and comparable != result:
                            previous_calls = []
                            tool_call_history[signature] = []
                        repeated_call_count = len(previous_calls) + 1
                        if previous_calls and isinstance(result, dict):
                            result = dict(result)
                            result["repeat_call_warning"] = repeat_notice
                        if (
                            max_identical_tool_calls > 0
                            and len(previous_calls) >= max_identical_tool_calls
                        ):
                            result = dict(result)
                            result["repeat_call_guard"] = True
                            result["repeat_call_warning"] = {
                                **repeat_notice,
                                "instruction": "The current result was revalidated. Repeated unchanged calls are now blocked; use other tools or synthesize from current evidence.",
                            }

                    tool_result_message_index = len(conversation) + 1
                    conversation.append(
                        {
                            "role": "tool",
                            "tool_call_id": tool_id,
                            # default=str keeps a single non-JSON-native value
                            # (bytes, set, Path) from discarding the whole tool
                            # result and replacing it with an error message.
                            "content": json.dumps(result, ensure_ascii=False, default=str),
                        }
                    )
                    tool_call_history.setdefault(signature, []).append(
                        {
                            "iteration": iterations,
                            "tool": func_name,
                            "tool_call_id": tool_id,
                            "assistant_message_index": assistant_message_index,
                            "tool_result_message_index": tool_result_message_index,
                            "arguments": func_args,
                            "blocked": bool(
                                isinstance(result, dict) and result.get("repeat_call_guard")
                            ),
                            "cached_replay": bool(
                                isinstance(result, dict) and result.get("cached_tool_result")
                            ),
                            "result": result if isinstance(result, dict) else None,
                        }
                    )
                    if recorder and trace_session:
                        recorder.record_tool_result(
                            trace_session,
                            iterations,
                            func_name,
                            func_args,
                            result,
                            tool_call_id=tool_id,
                            duration_ms=max(
                                0, int(round((time.monotonic() - tool_started) * 1000))
                            ),
                            blocked=bool(
                                isinstance(result, dict) and result.get("repeat_call_guard")
                            ),
                            cached_replay=bool(
                                isinstance(result, dict) and result.get("cached_tool_result")
                            ),
                            repeat_count=repeated_call_count,
                        )

                    if isinstance(result, dict) and result.get("repeat_call_guard"):
                        loop_guard_disabled_tools.add(func_name)
                        loop_guard_recovery = {
                            "tool": func_name,
                            "arguments": func_args,
                            "repeat_count": repeated_call_count,
                            "disabled_tools": sorted(loop_guard_disabled_tools),
                        }
                        logger.error(
                            "Conversation hit repeated identical tool call; disabling only "
                            "the offending tool: "
                            "%s %s (repeat #%d)",
                            func_name,
                            func_args,
                            repeated_call_count,
                        )
                        loop_guard_fired = True
                        self._record_loop_guard_event(
                            trace_session,
                            iterations,
                            tool=func_name,
                            repeat_count=repeated_call_count,
                            disabled_tools=sorted(loop_guard_disabled_tools),
                            scope="tool",
                            recovered=False,
                        )
                        if func_name not in loop_guard_tools_triggered_this_iteration:
                            loop_guard_tools_triggered_this_iteration.append(func_name)

                except CancellationError:
                    raise
                except Exception as e:
                    logger.error(f"Tool execution failed: {e}")
                    conversation.append(
                        {
                            "role": "tool",
                            "tool_call_id": tool_id,
                            "content": json.dumps({"error": str(e)}),
                        }
                    )
                    if recorder and trace_session:
                        recorder.record_tool_result(
                            trace_session,
                            iterations,
                            func_name,
                            func_args,
                            {},
                            error=str(e),
                            tool_call_id=tool_id,
                            duration_ms=max(
                                0, int(round((time.monotonic() - tool_started) * 1000))
                            ),
                            args_raw=func_args_str if not func_args else None,
                        )
            if loop_guard_tools_triggered_this_iteration:
                disabled_names = ", ".join(loop_guard_tools_triggered_this_iteration)
                conversation.append(
                    {
                        "role": "user",
                        "content": (
                            "The loop guard blocked repeated calls and disabled only these tools: "
                            f"{disabled_names}. Their latest tool messages contain the revalidated "
                            "results or available evidence. Other tools remain available; use them "
                            "only if needed, then produce the required final answer."
                        ),
                    }
                )
                continue

        if iterations >= max_iterations:
            logger.warning(
                f"Conversation reached max iterations ({max_iterations}). Possible loop."
            )
            # Log the last 2 assistant messages and tool results for debugging
            history_summary = []
            for msg in conversation[-4:]:
                role = msg.get("role")
                if role == "assistant":
                    content = msg.get("content") or "Tool Call"
                    history_summary.append(f"Assistant: {content[:100]}...")
                elif role == "tool":
                    content_preview = str(msg.get("content", ""))
                    history_summary.append(f"Tool Result: {content_preview[:100]}...")
            logger.debug(f"Last steps: {history_summary}")

        final_tokens = self.estimate_tokens(
            self._project_messages_for_model(
                conversation,
                preserve_reasoning_metadata=preserve_reasoning_metadata,
            )
        )
        logger.info(
            "Conversation ended (truncated=%s): %s iterations, final context ≈ %s tokens",
            iterations >= max_iterations
            or last_finish_reason in {"length", "context_window_exceeded"},
            iterations,
            f"{final_tokens:,}",
        )
        _record_session_end_traced(
            iterations,
            final_tokens,
            truncated=iterations >= max_iterations
            or last_finish_reason in {"length", "context_window_exceeded"},
            finish_reason_value=last_finish_reason,
            terminal_valid=terminal_tool_valid,
        )
        result_payload = {
            # The loop can exit with a trailing user message ("请继续" length
            # continuation, loop-guard notice, final-iteration instruction),
            # so the last conversation entry is not the model's answer.  Use
            # the same combined-assistant-content projection as the normal
            # completion paths instead of leaking the prompt text as content.
            "content": self._get_combined_content(conversation),
            "conversation": conversation,
            "iterations": iterations,
            "truncated": iterations >= max_iterations
            or last_finish_reason in {"length", "context_window_exceeded"},
            "context_tokens": final_tokens,
            "api_call_count": iterations - int(context_window_error is not None),
            "cumulative_prompt_tokens": cumulative_prompt_tokens,
            "cumulative_completion_tokens": cumulative_completion_tokens,
            "cumulative_total_tokens": cumulative_prompt_tokens + cumulative_completion_tokens,
            "tool_call_count": self._count_tool_result_messages(conversation),
            "finish_reason": last_finish_reason,
            "provider_model": last_provider_model,
            "final_tool_call_count": len(last_message.get("tool_calls") or []),
            "last_assistant_preview": self._assistant_preview(last_message),
            "terminal_tool_payload": terminal_payload,
            "terminal_tool_name": terminal_tool_name,
            "terminal_tool_valid": terminal_tool_valid,
            "terminal_tool_call_count": terminal_tool_call_count,
            "terminal_invalid_call_count": terminal_invalid_call_count,
        }
        if context_window_error is not None:
            result_payload["context_window_error"] = context_window_error
        if terminal_retry_error:
            result_payload["provider_error_type"] = terminal_retry_error
            result_payload["iterations_completed"] = iterations - 1
        if loop_guard_recovery:
            result_payload.update(
                {
                    "loop_guard_triggered": True,
                    "loop_guard_recovered": not result_payload.get("truncated"),
                    "repeated_tool_call": loop_guard_recovery,
                }
            )
        return result_payload

    @classmethod
    def _terminal_failure_signature(
        cls,
        tool_name: Any,
        arguments: Dict[str, Any],
        *,
        raw_arguments: Any,
        parse_failed: bool,
        error: str,
    ) -> str:
        if parse_failed:
            normalized_arguments: Any = str(raw_arguments)
        else:
            normalized_arguments = cls._normalize_tool_args(str(tool_name or ""), arguments)
        return json.dumps(
            {
                "tool": str(tool_name or ""),
                "arguments": normalized_arguments,
                "error": str(error or ""),
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )

    @staticmethod
    def _count_tool_result_messages(conversation: List[Dict[str, Any]]) -> int:
        return sum(
            1
            for message in conversation
            if message.get("role") == "tool" and not message.get("terminal_tool_result")
        )

    @staticmethod
    def _assistant_preview(message: Dict[str, Any], limit: int = 240) -> str:
        content = str(message.get("content") or "")
        if not content and message.get("reasoning_content"):
            content = str(message.get("reasoning_content") or "")
        if not content and message.get("tool_calls"):
            names = [
                str((tool_call.get("function") or {}).get("name") or "unknown")
                for tool_call in message.get("tool_calls") or []
            ]
            content = "tool_calls=" + ",".join(names)
        return LLMClient._truncate_text(content, limit)

    @classmethod
    def _response_token_usage(
        cls,
        response: Dict[str, Any],
        prompt_messages: List[Dict[str, Any]],
        assistant_message: Dict[str, Any],
    ) -> tuple[int, int]:
        raw_usage = response.get("usage")
        usage: Dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
        prompt_tokens = usage.get("prompt_tokens")
        completion_tokens = usage.get("completion_tokens")
        if not isinstance(prompt_tokens, int):
            prompt_tokens = cls.estimate_tokens(prompt_messages)
        if not isinstance(completion_tokens, int):
            completion_tokens = cls.estimate_tokens([assistant_message])
        return max(0, prompt_tokens), max(0, completion_tokens)

    @classmethod
    def _tool_call_signature(cls, tool_name: Any, arguments: Dict[str, Any]) -> str:
        """Return a stable signature for detecting identical tool calls."""
        normalized_tool = str(tool_name or "")
        normalized_args = cls._normalize_tool_args(normalized_tool, arguments)
        return (
            normalized_tool
            + ":"
            + json.dumps(
                normalized_args,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
        )

    @classmethod
    def _normalize_tool_args(cls, tool_name: str, value: Any, *, _root: bool = True) -> Any:
        if isinstance(value, dict):
            normalized = {
                str(key): cls._normalize_tool_args(tool_name, val, _root=False)
                for key, val in value.items()
            }
            if not _root:
                return normalized
            defaults: Dict[str, Dict[str, Any]] = {
                "search_code": {
                    "kinds": None,
                    "match_mode": "substring",
                    "path_prefix": None,
                    "limit": 20,
                    "offset": 0,
                },
                "read_code": {
                    "symbol_id": None,
                    "file_path": None,
                    "start_line": None,
                    "end_line": None,
                    "max_lines": 200,
                },
                "get_semantic_context": {
                    "symbol_id": None,
                    "query": None,
                    "limit": 20,
                    "offset": 0,
                },
                "query_code_graph": {"direction": "both", "depth": 1, "limit": 30, "offset": 0},
                "trace_data_flow": {
                    "max_call_depth": 3,
                    "include_may_alias": True,
                    "limit": 10,
                    "offset": 0,
                },
                "query_static_findings": {
                    "symbol_id": None,
                    "producers": None,
                    "rule_id": None,
                    "category": None,
                    "validation_states": None,
                    "limit": 20,
                    "offset": 0,
                },
            }
            for key, default in defaults.get(tool_name, {}).items():
                normalized.setdefault(key, default)
            if tool_name == "trace_data_flow":
                source = normalized.get("source")
                if isinstance(source, dict):
                    for key in ("name", "file_path", "line", "column"):
                        source.setdefault(key, None)
                sink = normalized.get("sink")
                if isinstance(sink, dict):
                    for key, default in (
                        ("query", None),
                        ("match_mode", "exact"),
                        ("name", None),
                        ("file_path", None),
                        ("line", None),
                        ("column", None),
                    ):
                        sink.setdefault(key, default)
            return normalized
        if isinstance(value, list):
            return [cls._normalize_tool_args(tool_name, item, _root=False) for item in value]
        return value

    @classmethod
    def _restore_portable_tool_args(
        cls,
        tool_name: str,
        arguments: Dict[str, Any],
        tools_schema: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Remove only nulls introduced by strict nullable-required adaptation.

        The provider sees a strict copy in which every optional property is
        required and nullable. Execution still validates against the original
        portable contract, so an artificial null must become an omitted field.
        Properties that were nullable in the original contract retain null.
        """
        from .base import _validate_json_value

        # Some compatible providers serialize absent opaque IDs as the string
        # "null". Neither ID vocabulary contains that value. Restore absence
        # only when the alternative locator/first-page request is explicit;
        # never rewrite literal search text, file names or continuation IDs.
        if (
            tool_name == "read_code"
            and arguments.get("symbol_id") == "null"
            and arguments.get("file_path")
        ) or (
            tool_name == "search_code"
            and arguments.get("view_id") == "null"
            and arguments.get("offset", 0) == 0
        ):
            arguments = dict(arguments)
            arguments["symbol_id" if tool_name == "read_code" else "view_id"] = None

        parameters: Dict[str, Any] = {}
        for tool in tools_schema:
            function = tool.get("function") if isinstance(tool, dict) else None
            if not isinstance(function, dict) or function.get("name") != tool_name:
                continue
            candidate = function.get("parameters")
            if isinstance(candidate, dict):
                parameters = candidate
            break

        def reference_target(reference: Any) -> Optional[Dict[str, Any]]:
            if not isinstance(reference, str) or not reference.startswith("#/"):
                return None
            target: Any = parameters
            for part in reference[2:].split("/"):
                key = part.replace("~1", "/").replace("~0", "~")
                target = target.get(key) if isinstance(target, dict) else None
            return target if isinstance(target, dict) else None

        def matches(
            value: Any,
            schema: Dict[str, Any],
            seen: frozenset[tuple[int, int]] = frozenset(),
        ) -> bool:
            marker = (id(value), id(schema))
            if marker in seen:
                return False
            seen = seen | {marker}
            if "$ref" in schema:
                target = reference_target(schema["$ref"])
                if target is None or not matches(value, target, seen):
                    return False
            # Reuse the ordinary scalar and object-shape constraints, then
            # validate actual children here so local refs keep their root scope.
            shallow = {key: item for key, item in schema.items() if key not in ("anyOf", "oneOf")}
            properties = schema.get("properties")
            if isinstance(properties, dict):
                shallow["properties"] = {key: {} for key in properties}
            if isinstance(schema.get("items"), dict):
                shallow["items"] = {}
            if _validate_json_value(shallow, value, "") is not None:
                return False
            if isinstance(value, dict) and isinstance(properties, dict):
                for key, item in value.items():
                    child_schema = properties.get(key)
                    if isinstance(child_schema, dict) and not matches(item, child_schema, seen):
                        return False
            if isinstance(value, list) and isinstance(schema.get("items"), dict):
                if any(not matches(item, schema["items"], seen) for item in value):
                    return False
            for keyword in ("anyOf", "oneOf"):
                variants = schema.get(keyword)
                if isinstance(variants, list):
                    count = sum(
                        isinstance(variant, dict) and matches(value, variant, seen)
                        for variant in variants
                    )
                    if count == 0 or keyword == "oneOf" and count != 1:
                        return False
            return True

        def allows_null(schema: Dict[str, Any]) -> bool:
            return matches(None, schema)

        def restore(
            value: Any,
            schema: Dict[str, Any],
            seen: frozenset[tuple[int, int]] = frozenset(),
        ) -> Any:
            marker = (id(value), id(schema))
            if marker in seen:
                return value
            seen = seen | {marker}
            if "$ref" in schema:
                target = reference_target(schema["$ref"])
                if target is not None:
                    value = restore(value, target, seen)
            if isinstance(value, dict):
                properties = schema.get("properties")
                properties = properties if isinstance(properties, dict) else {}
                required = set(schema.get("required") or [])
                result: Dict[str, Any] = {}
                for key, item in value.items():
                    property_schema = properties.get(key)
                    if not isinstance(property_schema, dict):
                        result[key] = item
                        continue
                    if item is None and key not in required and not allows_null(property_schema):
                        continue
                    result[key] = restore(item, property_schema, seen)
                value = result
            elif isinstance(value, list):
                item_schema = schema.get("items")
                if isinstance(item_schema, dict):
                    value = [restore(item, item_schema, seen) for item in value]
            if matches(value, schema):
                return value
            for keyword in ("anyOf", "oneOf"):
                variants = schema.get(keyword)
                if not isinstance(variants, list):
                    continue
                candidates = []
                for variant in variants:
                    if not isinstance(variant, dict):
                        continue
                    candidate = restore(value, variant, seen)
                    if matches(candidate, schema) and candidate not in candidates:
                        candidates.append(candidate)
                # Never guess between branches that remove different fields.
                # Keep the invalid payload for the ordinary validator to explain.
                if len(candidates) == 1:
                    return candidates[0]
            return value

        restored = restore(arguments, parameters)
        return restored if isinstance(restored, dict) else dict(arguments)

    @staticmethod
    def _build_repeat_tool_notice(
        tool_name: Any,
        arguments: Dict[str, Any],
        current_tool_call_id: Any,
        previous_calls: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        first = previous_calls[0] if previous_calls else None
        latest = previous_calls[-1] if previous_calls else None
        notice: Dict[str, Any] = {
            "tool": tool_name,
            "arguments": arguments,
            "current_tool_call_id": current_tool_call_id,
            "identical_previous_call_count": len(previous_calls),
            "instruction": (
                "This exact tool call has already appeared in the current conversation. "
                "Use the newly validated result; prior results are historical evidence "
                "and may no longer describe current inputs."
            ),
        }
        if first:
            notice["first_seen"] = {
                "iteration": first.get("iteration"),
                "assistant_tool_call_id": first.get("tool_call_id"),
                "assistant_message_index": first.get("assistant_message_index"),
                "tool_result_message_index": first.get("tool_result_message_index"),
            }
        if latest and latest is not first:
            notice["latest_seen"] = {
                "iteration": latest.get("iteration"),
                "assistant_tool_call_id": latest.get("tool_call_id"),
                "assistant_message_index": latest.get("assistant_message_index"),
                "tool_result_message_index": latest.get("tool_result_message_index"),
            }
        return notice

    def _parse_tool_args(self, func_args_str: Any) -> Dict[str, Any]:
        """Parse tool arguments, with fallbacks for slightly malformed JSON."""

        def checked(value: Dict[str, Any]) -> Dict[str, Any]:
            # Python's JSON decoder accepts NaN/Infinity; they are not JSON
            # arguments and must not enter a tool or its subsequent transcript.
            json.dumps(value, allow_nan=False)
            return value

        if isinstance(func_args_str, dict):
            return checked(func_args_str)
        if func_args_str is None:
            return {}
        if not isinstance(func_args_str, str):
            raise ValueError("Tool arguments must be a JSON object")
        try:
            parsed_json = json.loads(func_args_str)
            if not isinstance(parsed_json, dict):
                raise ValueError("Tool arguments must be a JSON object")
            return checked(parsed_json)
        except json.JSONDecodeError as exc:
            stripped = func_args_str.strip()
            if not stripped:
                return {}

            try:
                parsed = ast.literal_eval(stripped)
                if isinstance(parsed, dict):
                    logger.warning("Recovered tool arguments via literal_eval.")
                    return checked(parsed)
            except (ValueError, SyntaxError):
                pass

            sanitized = self._sanitize_tool_args(stripped)
            if sanitized != stripped:
                for candidate in (sanitized, self._pythonize_json_literals(sanitized)):
                    try:
                        parsed = json.loads(candidate)
                        if isinstance(parsed, dict):
                            logger.warning("Recovered tool arguments via sanitized JSON.")
                            return checked(parsed)
                    except json.JSONDecodeError:
                        try:
                            parsed = ast.literal_eval(candidate)
                            if isinstance(parsed, dict):
                                logger.warning(
                                    "Recovered tool arguments via sanitized literal_eval."
                                )
                                return checked(parsed)
                        except (ValueError, SyntaxError):
                            continue

            pythonized = self._pythonize_json_literals(stripped)
            if pythonized != stripped:
                try:
                    parsed = ast.literal_eval(pythonized)
                    if isinstance(parsed, dict):
                        logger.warning("Recovered tool arguments via pythonized literal_eval.")
                        return checked(parsed)
                except (ValueError, SyntaxError):
                    pass

            logger.error("Invalid tool arguments JSON; no lossless repair was available.")
            raise ValueError(f"Invalid tool arguments JSON: {exc}") from exc

    @staticmethod
    def _sanitize_tool_args(text: str) -> str:
        """Attempt to normalize JSON-like tool argument strings."""
        # Match quoted tokens first so syntax repairs never alter source,
        # search queries, paths, or other literal argument values.
        pattern = (
            r"""(?P<string>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"""
            r"|(?P<trailing>,\s*(?=[}\]]))"
            r"|(?P<key>(?<=[{,])\s*[A-Za-z_][A-Za-z0-9_]*\s*:)"
        )

        def repair(match: re.Match[str]) -> str:
            if match.group("string") is not None:
                return match.group(0)
            if match.group("trailing") is not None:
                return ""
            return json.dumps(match.group("key")[:-1].strip()) + ":"

        return re.sub(pattern, repair, text.strip())

    @staticmethod
    def _pythonize_json_literals(text: str) -> str:
        """Swap JSON literals for Python equivalents for literal_eval."""
        pattern = (
            r"""(?P<string>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"""
            r"|(?P<literal>\b(?:null|true|false)\b)"
        )
        replacements = {"null": "None", "true": "True", "false": "False"}
        return re.sub(
            pattern,
            lambda match: (
                match.group(0)
                if match.group("string") is not None
                else replacements[match.group("literal").lower()]
            ),
            text,
            flags=re.IGNORECASE,
        )
