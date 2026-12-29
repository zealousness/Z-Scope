"""
Configuration management for Z-SCOPE.
"""

from __future__ import annotations

import os
import hashlib
import math
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Optional, Dict, Any, List, Sequence, Tuple, TYPE_CHECKING
import logging

from ..framework.context_window import (
    DEFAULT_CONTEXT_WINDOW,
    DEFAULT_MAX_TOKENS,
    validate_context_windows,
)

if TYPE_CHECKING:
    # Import cycle guard: v3 imports this module at runtime; this import only
    # exists for the ``user_config_v3`` annotation below.
    from .v3 import UserConfigV3

_yaml: Any
try:
    import yaml as _yaml
except ImportError:
    _yaml = None

yaml: Any = _yaml

logger = logging.getLogger(__name__)


SUPPORTED_PROJECT_LANGUAGES = {"auto", "c_cpp", "java"}


def resolve_scan_depth(config_or_analysis: Any) -> str:
    """Resolve an effective depth from legacy analysis settings or scan.depth."""
    analysis = getattr(config_or_analysis, "analysis", config_or_analysis)
    for name in (
        "security_discovery_profile",
        "active_discovery_profile",
        "discovery_profile",
        "scan_profile",
        "analysis_profile",
    ):
        raw = getattr(analysis, name, None)
        if raw not in (None, ""):
            break
    else:
        raw = getattr(getattr(config_or_analysis, "scan", None), "depth", None)

    depth = str(raw or "").strip().lower()
    if depth in {"standard", "default", "balanced"}:
        return "balanced"
    if depth in {"thorough", "full", "deep"}:
        return "deep"
    return "fast"


def normalize_project_language(value: Any, default: str = "auto") -> str:
    """Normalize public language aliases and reject ambiguous values."""

    text = str(value or default).strip().lower().replace("-", "_")
    aliases = {
        "c": "c_cpp",
        "cc": "c_cpp",
        "cpp": "c_cpp",
        "c++": "c_cpp",
        "javasrc": "java",
        "java_src": "java",
    }
    normalized = aliases.get(text, text)
    if normalized not in SUPPORTED_PROJECT_LANGUAGES:
        raise ValueError(f"Invalid project.language {value!r}; expected auto, c_cpp, or java")
    return normalized


def detect_project_language(source_root: Path) -> str:
    """Detect Java before C/C++, while preferring C/C++ for mixed repositories."""

    root = Path(source_root)
    java_markers = ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle")
    c_markers = ("compile_commands.json", "CMakeLists.txt", "Makefile", "meson.build")
    has_java_marker = any((root / marker).exists() for marker in java_markers)
    has_c_marker = any((root / marker).exists() for marker in c_markers)
    if has_c_marker:
        return "c_cpp"
    if has_java_marker:
        return "java"
    try:
        if next(root.rglob("*.c"), None) or next(root.rglob("*.cpp"), None):
            return "c_cpp"
        if next(root.rglob("*.java"), None):
            return "java"
    except OSError:
        pass
    return "c_cpp"


def _normalize_llm_base_urls(value: Any, default: str = "https://api.openai.com/v1") -> List[str]:
    if value is None:
        raw_items: List[Any] = [default]
    elif isinstance(value, str):
        raw_items = [value]
    elif isinstance(value, list):
        raw_items = value
    else:
        raw_items = [value]

    urls: List[str] = []
    for item in raw_items:
        if isinstance(item, dict):
            item = item.get("url") or item.get("base_url")
        cleaned = str(item or "").strip().rstrip("/")
        if cleaned:
            urls.append(cleaned)
    return urls or [default.rstrip("/")]


def pair_llm_endpoints(urls: Sequence[str], keys: Sequence[str]) -> List[tuple[str, str]]:
    """Broadcast one URL or key, otherwise pair by position before deduplication."""
    if not urls or not keys:
        raise ValueError("At least one LLM base URL and credential slot is required")
    if len(urls) != len(keys) and min(len(urls), len(keys)) != 1:
        raise ValueError("base_urls and api_keys must have equal lengths or one list must have one item")
    count = max(len(urls), len(keys))
    slots = list(dict.fromkeys(zip(
        [url.strip().rstrip("/") for url in urls] * (count if len(urls) == 1 else 1),
        list(keys) * (count if len(keys) == 1 else 1),
    )))
    if any(not url for url, _key in slots):
        raise ValueError("LLM base URLs must not be empty")
    return slots


def llm_credential_fingerprint(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _optional_positive_seconds(value: Any, default: Optional[float]) -> Optional[float]:
    """Parse a deadline once, preserving one-release legacy sentinel support.

    New configuration should use ``null`` for unlimited.  Legacy ``0``, ``-1``
    and ``"unlimited"`` are accepted here only so individual subsystems never
    assign conflicting meanings to them.
    """
    if value is None:
        return None
    if isinstance(value, str) and value.strip().lower() in {
        "",
        "none",
        "null",
        "unlimited",
    }:
        return None
    try:
        seconds = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid deadline value: {value!r}") from exc
    return seconds if seconds > 0 else None


def minimum_optional_positive_seconds(*values: Any) -> Optional[float]:
    """Return the strictest configured deadline, or ``None`` if all are unlimited."""

    parsed = [_optional_positive_seconds(value, None) for value in values if value is not None]
    positive = [value for value in parsed if value is not None]
    return min(positive) if positive else None


def _optional_positive_int(value: Any, default: Optional[int]) -> Optional[int]:
    """Parse an optional positive limit at the configuration boundary.

    ``null`` is the canonical unlimited value.  Legacy non-positive numbers
    and the string ``unlimited`` remain accepted for one release, but are
    normalized here so downstream schedulers never assign their own meaning.
    """

    if value is None:
        return default
    if isinstance(value, str) and value.strip().lower() in {
        "",
        "none",
        "null",
        "unlimited",
    }:
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid positive integer limit: {value!r}") from exc
    return parsed if parsed > 0 else None


def _bounded_cache_entries(value: Any, default: int = 4096) -> int:
    """Normalize a bounded cache size; ``null`` means the cache is disabled."""

    if value is None:
        return 0
    if isinstance(value, str) and value.strip().lower() in {
        "",
        "none",
        "null",
        "disabled",
        "unlimited",
    }:
        return 0
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid cache entry limit: {value!r}") from exc
    return parsed if parsed > 0 else 0


def _normalize_budget_exhaustion_policy(value: Any) -> str:
    """Normalize runtime budgets to observability-only semantics.

    Budgets are tuning signals, not cancellation authority.  Legacy
    ``cancel``/``hard`` spellings remain accepted for one release, but are
    deliberately mapped to ``observe`` so an available LLM cannot be turned
    into an entry failure merely by exhausting a local budget.
    """

    normalized = str(value or "observe").strip().lower().replace("-", "_")
    aliases = {
        "observe": "observe",
        "observe_only": "observe",
        "soft": "observe",
        "cancel": "observe",
        "hard": "observe",
        "enforce": "observe",
    }
    try:
        return aliases[normalized]
    except KeyError as exc:
        raise ValueError(
            "Invalid budget_exhaustion_policy "
            f"{value!r}; expected 'observe' (legacy cancel/hard are accepted "
            "as observe-only aliases)."
        ) from exc


@dataclass(frozen=True)
class LLMModelSpec:
    """Per-model configuration under one LLM provider."""

    id: str
    rate_limit_per_minute: Optional[int] = None
    max_concurrent_requests: Optional[int] = None
    context_window: Optional[int] = None

    def __post_init__(self) -> None:
        cleaned = str(self.id or "").strip()
        if not cleaned:
            raise ValueError("LLM model id must not be empty")
        object.__setattr__(self, "id", cleaned)
        for field_name in ("rate_limit_per_minute", "max_concurrent_requests", "context_window"):
            raw = getattr(self, field_name)
            if raw is not None:
                if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
                    raise ValueError(f"LLM model {field_name} must be a positive integer")


@dataclass(frozen=True)
class LLMProviderConfig:
    """One base_url-indexed provider holding multiple API keys and models."""

    base_url: str
    api_keys: Tuple[str, ...] = field(repr=False)
    models: Tuple[LLMModelSpec, ...]
    rate_limit_per_minute: Optional[int] = None
    max_concurrent_requests: Optional[int] = None
    supports_structured_output: Optional[bool] = None

    def __post_init__(self) -> None:
        cleaned_url = str(self.base_url or "").strip().rstrip("/")
        if not cleaned_url:
            raise ValueError("LLM provider base_url must not be empty")
        object.__setattr__(self, "base_url", cleaned_url)
        keys = tuple(dict.fromkeys(str(k) for k in self.api_keys))
        if not keys:
            raise ValueError("LLM provider requires at least one API key")
        object.__setattr__(self, "api_keys", keys)
        normalized_models: List[LLMModelSpec] = []
        seen_models: set[str] = set()
        for item in self.models:
            spec = item if isinstance(item, LLMModelSpec) else LLMModelSpec(id=str(item))
            if spec.id in seen_models:
                raise ValueError(
                    f"Duplicate model id {spec.id!r} under provider base_url {cleaned_url!r}"
                )
            seen_models.add(spec.id)
            normalized_models.append(spec)
        if not normalized_models:
            raise ValueError("LLM provider requires at least one model")
        object.__setattr__(self, "models", tuple(normalized_models))
        for field_name in ("rate_limit_per_minute", "max_concurrent_requests"):
            raw = getattr(self, field_name)
            if raw is not None:
                if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
                    raise ValueError(f"LLM provider {field_name} must be a positive integer")


@dataclass(frozen=True)
class LLMRouteSpec:
    """One concrete dispatchable route: (base_url, api_key, model)."""

    base_url: str
    api_key: str = field(repr=False)
    model: str
    slot_index: int = 1
    provider_rate_limit_per_minute: Optional[int] = None
    provider_max_concurrent_requests: Optional[int] = None
    model_rate_limit_per_minute: Optional[int] = None
    model_max_concurrent_requests: Optional[int] = None
    context_window: Optional[int] = None
    supports_structured_output: Optional[bool] = None


@dataclass
class LLMConfig:
    """Configuration for LLM client."""

    api_key: str = field(default="", repr=False)
    base_url: str = "https://api.openai.com/v1"
    base_urls: List[str] = field(default_factory=list)
    base_url_rate_limit_per_minute: Optional[int] = None
    base_url_max_concurrent_requests: Optional[int] = None
    models: List[str] = field(default_factory=list)
    model_rate_limits_per_minute: Dict[str, int] = field(default_factory=dict)
    providers: List[LLMProviderConfig] = field(default_factory=list)
    max_tokens: int = DEFAULT_MAX_TOKENS
    timeout: Optional[float] = 120.0
    max_retries: int = 2
    retry_until_available: bool = False
    supports_structured_output: bool = False
    context_window: int = DEFAULT_CONTEXT_WINDOW
    model_context_windows: Dict[str, int] = field(default_factory=dict)
    supports_vision: bool = False
    api_keys: List[str] = field(default_factory=list, repr=False)
    endpoint_slots: List[tuple[str, str]] = field(init=False, repr=False)
    route_specs: List[LLMRouteSpec] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.model_context_windows = validate_context_windows(
            self.context_window, self.model_context_windows
        )
        normalized_model_rpm: Dict[str, int] = {}
        for model_name, rpm in (self.model_rate_limits_per_minute or {}).items():
            if not isinstance(model_name, str) or not model_name.strip():
                raise ValueError("model_rate_limits_per_minute requires non-empty model names")
            if isinstance(rpm, bool) or not isinstance(rpm, int) or rpm <= 0:
                raise ValueError(
                    f"model_rate_limits_per_minute.{model_name} must be a positive integer"
                )
            normalized_model_rpm[model_name.strip()] = int(rpm)
        self.model_rate_limits_per_minute = normalized_model_rpm
        self.base_url_rate_limit_per_minute = _optional_positive_int(
            self.base_url_rate_limit_per_minute,
            None,
        )
        self.base_url_max_concurrent_requests = _optional_positive_int(
            self.base_url_max_concurrent_requests,
            None,
        )
        self.timeout = _optional_positive_seconds(self.timeout, 120.0)

        if self.providers:
            seen_urls: set[str] = set()
            normalized_providers: List[LLMProviderConfig] = []
            slots: List[tuple[str, str]] = []
            seen_slots: set[tuple[str, str]] = set()
            all_models: List[str] = []
            for provider in self.providers:
                if provider.base_url in seen_urls:
                    raise ValueError(
                        f"Duplicate provider base_url {provider.base_url!r}; "
                        "group multiple api_keys and models under one provider entry"
                    )
                seen_urls.add(provider.base_url)
                normalized_providers.append(provider)
                for key in provider.api_keys:
                    slot = (provider.base_url, key)
                    if slot not in seen_slots:
                        seen_slots.add(slot)
                        slots.append(slot)
                for spec in provider.models:
                    if spec.id not in all_models:
                        all_models.append(spec.id)
            self.providers = normalized_providers
            self.endpoint_slots = slots
            self.base_urls = [p.base_url for p in normalized_providers]
            self.base_url = self.base_urls[0]
            self.models = all_models
            self.api_key = slots[0][1]
            self.api_keys = []
            slot_to_index = {slot: idx for idx, slot in enumerate(slots, start=1)}
            routes: List[LLMRouteSpec] = []
            seen_routes: set[tuple[str, str, str]] = set()
            for provider in normalized_providers:
                prov_rpm = (
                    provider.rate_limit_per_minute
                    if provider.rate_limit_per_minute is not None
                    else self.base_url_rate_limit_per_minute
                )
                prov_conc = (
                    provider.max_concurrent_requests
                    if provider.max_concurrent_requests is not None
                    else self.base_url_max_concurrent_requests
                )
                prov_struct = (
                    provider.supports_structured_output
                    if provider.supports_structured_output is not None
                    else self.supports_structured_output
                )
                for model_spec in provider.models:
                    model_rpm = (
                        model_spec.rate_limit_per_minute
                        if model_spec.rate_limit_per_minute is not None
                        else self.model_rate_limits_per_minute.get(model_spec.id)
                    )
                    model_ctx = (
                        model_spec.context_window
                        if model_spec.context_window is not None
                        else self.model_context_windows.get(model_spec.id)
                    )
                    for key in provider.api_keys:
                        rkey = (provider.base_url, key, model_spec.id)
                        if rkey in seen_routes:
                            continue
                        seen_routes.add(rkey)
                        routes.append(
                            LLMRouteSpec(
                                base_url=provider.base_url,
                                api_key=key,
                                model=model_spec.id,
                                slot_index=slot_to_index[(provider.base_url, key)],
                                provider_rate_limit_per_minute=prov_rpm,
                                provider_max_concurrent_requests=prov_conc,
                                model_rate_limit_per_minute=model_rpm,
                                model_max_concurrent_requests=model_spec.max_concurrent_requests,
                                context_window=model_ctx,
                                supports_structured_output=prov_struct,
                            )
                        )
            self.route_specs = routes
            return

        if self.api_key and self.api_keys:
            raise ValueError("Specify either api_key or api_keys")
        urls = _normalize_llm_base_urls(self.base_urls or self.base_url)
        self.endpoint_slots = pair_llm_endpoints(urls, self.api_keys or [self.api_key])
        # Keep positional duplicates for dataclass copies of multi-key profiles.
        self.base_urls = urls if len(self.api_keys) > 1 else list(dict.fromkeys(urls))
        self.base_url = self.base_urls[0]
        slot_to_index = {slot: idx for idx, slot in enumerate(self.endpoint_slots, start=1)}
        routes = []
        for model_name in self.models:
            model_rpm = self.model_rate_limits_per_minute.get(model_name)
            model_ctx = self.model_context_windows.get(model_name)
            for url, key in self.endpoint_slots:
                routes.append(
                    LLMRouteSpec(
                        base_url=url,
                        api_key=key,
                        model=model_name,
                        slot_index=slot_to_index[(url, key)],
                        provider_rate_limit_per_minute=self.base_url_rate_limit_per_minute,
                        provider_max_concurrent_requests=self.base_url_max_concurrent_requests,
                        model_rate_limit_per_minute=model_rpm,
                        model_max_concurrent_requests=None,
                        context_window=model_ctx,
                        supports_structured_output=self.supports_structured_output,
                    )
                )
        self.route_specs = routes

    def explicit_slot_capacity(self) -> Optional[int]:
        """Sum per-slot concurrency caps when every slot declares an explicit limit."""
        if self.providers:
            total = 0
            for provider in self.providers:
                cap = provider.max_concurrent_requests or self.base_url_max_concurrent_requests
                if not cap:
                    return None
                total += cap * len(provider.api_keys)
            return total if total > 0 else None
        if self.base_url_max_concurrent_requests:
            return self.base_url_max_concurrent_requests * max(1, len(self.endpoint_slots))
        return None

    def total_slot_capacity(self, default_per_slot: int = 16) -> int:
        """Aggregate concurrency across every (base_url, api_key) slot in this profile."""
        if self.providers:
            total = 0
            for provider in self.providers:
                cap = (
                    provider.max_concurrent_requests
                    or self.base_url_max_concurrent_requests
                    or default_per_slot
                )
                total += cap * len(provider.api_keys)
            return max(1, total)
        per_slot = self.base_url_max_concurrent_requests or default_per_slot
        return max(1, per_slot * max(1, len(self.endpoint_slots)))


@dataclass
class AgentConfig:
    """Configuration for a specific agent."""

    name: str
    task: Optional[str] = None
    enabled: bool = True
    llm_ref: Optional[str] = None
    skills: List[str] = field(default_factory=list)
    tools: List[str] = field(default_factory=list)
    mcp_servers: List[str] = field(default_factory=list)
    can_spawn_subagents: Optional[bool] = None
    entry_custom_prompt: Optional[str] = None


@dataclass
class EntryDiscoveryConfig:
    """Configuration for automatic entry-point discovery."""

    enabled: bool = False
    max_entries: int = 2000
    max_functions: int = 10000
    interface_files: List[str] = field(default_factory=list)
    search_root: Optional[Path] = None


@dataclass
class WikiConfig:
    """Public project Wiki controls; off remains the compatibility default."""

    mode: str = "off"  # off | build_only | shadow | active
    auto_maintain: bool = False
    state_dir: str = ".zscope/knowledge/wiki"
    compiler_enabled: bool = True
    document_exclude: List[str] = field(default_factory=list)
    explanatory_overrides: List[str] = field(default_factory=list)
    generated_overrides: List[str] = field(default_factory=list)
    max_file_bytes: int = 10 * 1024 * 1024
    max_files: int = 10_000
    max_total_bytes: int = 100 * 1024 * 1024
    # Wiki-local limits are opt-in. ``None`` means unlimited; the ordinary
    # LLM profile max_tokens remains the physical request ceiling.
    compiler_max_tokens: Optional[int] = None
    max_wall_seconds: Optional[int] = None
    max_constraints: Optional[int] = None

    imports_dir: str = ".zscope/knowledge/imports"
    project_brief_enabled: bool = True
    vision_llm_ref: Optional[str] = None
    vision_max_pages_per_doc: int = 50

    def __post_init__(self) -> None:
        self.mode = str(self.mode or "off").strip().lower().replace("-", "_")
        if self.mode not in {"off", "build_only", "shadow", "active"}:
            raise ValueError("project.wiki.mode must be off, build_only, shadow, or active")
        self.state_dir = str(self.state_dir or ".zscope/knowledge/wiki").strip()
        if (
            not self.state_dir
            or Path(self.state_dir).is_absolute()
            or ".." in Path(self.state_dir).parts
        ):
            raise ValueError("project.wiki.state_dir must be project-root relative")
        if not isinstance(self.imports_dir, str):
            raise ValueError("project.wiki.imports_dir must be project-root relative")
        self.imports_dir = self.imports_dir.strip()
        imports_path = Path(self.imports_dir)
        if (
            not imports_path.parts
            or PureWindowsPath(self.imports_dir).anchor
            or "\\" in self.imports_dir
            or ".." in imports_path.parts
        ):
            raise ValueError("project.wiki.imports_dir must be project-root relative")
        if (
            isinstance(self.vision_max_pages_per_doc, bool)
            or not isinstance(self.vision_max_pages_per_doc, int)
            or self.vision_max_pages_per_doc <= 0
        ):
            raise ValueError("project.wiki.vision_max_pages_per_doc must be a positive integer")
        self.max_file_bytes = int(self.max_file_bytes)
        self.max_files = int(self.max_files)
        self.max_total_bytes = int(self.max_total_bytes)
        self.compiler_max_tokens = _optional_positive_int(self.compiler_max_tokens, None)
        self.max_wall_seconds = _optional_positive_int(self.max_wall_seconds, None)
        self.max_constraints = _optional_positive_int(self.max_constraints, None)
        if min(self.max_file_bytes, self.max_files, self.max_total_bytes) <= 0:
            raise ValueError("project.wiki limits must be positive")


@dataclass
class ReviewMemoryConfig:
    mode: str = "off"
    state_dir: str = ".zscope/review-memory"
    project_scope: str = "project"
    extraction: str = "auto_extract"
    llm_enabled: bool = True
    max_patterns_per_finding: int = 3
    max_context_tokens: int = 1200
    stale_on_source_drift: bool = True
    allow_direct_suppression: bool = False
    auto_fold_verified_matches: bool = True

    def __post_init__(self) -> None:
        self.mode = str(self.mode or "off").strip().lower()
        if self.mode not in {"off", "archive", "extract", "active"}:
            raise ValueError("project.review_memory.mode must be off, archive, extract, or active")
        path = Path(str(self.state_dir or ".zscope/review-memory"))
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("project.review_memory.state_dir must be project-root relative")
        if self.project_scope != "project" or self.extraction not in {"auto_extract", "async_cli"}:
            raise ValueError("review memory requires project scope and auto_extract or async_cli extraction")
        if self.max_patterns_per_finding < 0 or self.max_context_tokens < 0:
            raise ValueError("review memory limits must be non-negative")
        if self.allow_direct_suppression:
            raise ValueError("review memory cannot enable direct suppression")


@dataclass
class ScanLLMProfiles:
    """User-selected LLM profiles for stable runtime roles."""

    modeling: str = "default"
    analysis: str = "default"
    validation: str = "default"
    wiki_compiler: Optional[str] = None
    review_memory: Optional[str] = None


def resolve_llm_profile_ref(config: Any, role: str) -> str:
    """Resolve the declared llms profile name for a runtime role.

    Supports ``modeling``, ``analysis``, ``validation``, ``wiki_compiler``,
    ``review_memory``, and ``vision`` while keeping backward-compatible
    fallbacks to named profiles or ``default``.
    """

    llms = getattr(config, "llms", None) or {}
    if role == "vision":
        wiki = getattr(getattr(config, "project", None), "wiki", None)
        ref = str(getattr(wiki, "vision_llm_ref", "") or "")
        return ref if ref and (not llms or ref in llms) else ""

    profiles = getattr(getattr(config, "scan", None), "llm_profiles", None)
    configured = str(getattr(profiles, role, "") or "")
    if configured:
        if not llms or configured in llms:
            return configured

    if role in {"wiki_compiler", "review_memory"}:
        if role in llms:
            return role
        return "default"

    legacy_agent_names = {
        "modeling": ("semantic_modeler",),
        "analysis": ("active_discovery", "vulnerability_analyzer"),
        "validation": ("validator_agent",),
    }.get(role, ())
    agents = getattr(getattr(config, "project", None), "agents", None) or ()
    for item in agents:
        if (
            str(getattr(item, "name", "") or "") in legacy_agent_names
            and bool(getattr(item, "enabled", True))
        ):
            ref = str(getattr(item, "llm_ref", "") or "")
            if ref and (not llms or ref in llms):
                return ref
    return "default"


@dataclass
class ScanConfig:
    """Small public scan intent surface."""

    task: str = ""
    llm_profiles: ScanLLMProfiles = field(default_factory=ScanLLMProfiles)
    depth: str = "fast"
    # Runtime audit metadata for the public depth control.
    depth_source: str = "default"
    # Internal, read-only rollout audit state.  These fields are not accepted
    # by public config v3 and are populated only after CLI/YAML precedence has
    # been resolved.
    requested_depth: str = ""
    requested_depth_source: str = ""
    rollout: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ConcurrencyConfig:
    """Explicit worker and LLM capacity limits supplied by the user."""

    entry_workers: int = 4
    validator_workers: int = 2
    investigator_workers: int = 1
    evidence_completion_workers: int = 2
    index_workers: int = 4
    wiki_compiler_workers: int = 4
    svf_workers: Optional[int] = None
    llm_max_inflight: int = 4

    hierarchical_workers: Optional[int] = None
    fast_static_workers: Optional[int] = None

    @property
    def effective_hierarchical_workers(self) -> int:
        return self.hierarchical_workers or min(self.validator_workers, 8)

    def __post_init__(self) -> None:
        values = {
            "entry_workers": self.entry_workers,
            "validator_workers": self.validator_workers,
            "investigator_workers": self.investigator_workers,
            "evidence_completion_workers": self.evidence_completion_workers,
            "index_workers": self.index_workers,
            "wiki_compiler_workers": self.wiki_compiler_workers,
            "llm_max_inflight": self.llm_max_inflight,
        }
        if self.hierarchical_workers is not None:
            values["hierarchical_workers"] = self.hierarchical_workers
        if self.svf_workers is not None:
            values["svf_workers"] = self.svf_workers
        if self.fast_static_workers is not None:
            values["fast_static_workers"] = self.fast_static_workers
        for name, value in values.items():
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"concurrency.{name} must be a positive integer")


@dataclass
class RuntimeAgentConfig:
    """Internal mapping from stable agents to public LLM capacity roles."""

    name: str
    llm_role: str
    enabled: bool = True
    can_spawn_subagents: Optional[bool] = None


@dataclass
class RuntimeSpecProvenance:
    """Auditable identity of the effective internal runtime specification."""

    version: int = 1
    source_path: str = ""
    sha256: str = ""
    developer_override: bool = False


@dataclass
class DiffImpactConfig:
    """Configuration for diff-impact entry planning."""

    strategy: str = "semantic_obligation"
    llm_triage: str = "on_demand"
    caller_search_depth_by_intent: Dict[str, int] = field(
        default_factory=lambda: {
            "new_external_api": 3,
            "resource_acquire_change": 4,
            "input_boundary_change": 4,
            "dispatcher_route_change": 3,
            "thread_or_callback_entry_change": 4,
            "resource_release_change": 6,
            "sink_or_check_change": 5,
            "lock_release_change": 5,
            "destroy_or_unregister_change": 6,
            "ownership_transfer_change": 5,
            "container_registration_change": 5,
            "lifecycle_contract_change": 5,
            "local_logic_change": 2,
            "comment_or_trivial_change": 1,
            "declaration_or_contract_change": 3,
        }
    )


@dataclass
class IndexingConfig:
    """Configuration for code indexing."""

    backend: str = "regex"
    # Joern 配置
    joern_path: str = "joern"
    joern_server_host: str = "127.0.0.1"
    joern_server_port: int = 8080
    joern_heap_size: str = "8g"
    # Clang 配置（Phase 1+）
    clangd_path: str = "clangd"
    clang_frontend: str = "auto"
    clang_indexer_path: str = "zscope-clang-indexer"
    knowledge_db_path: str = ".zscope/knowledge/code_knowledge.db"
    batch_size: int = 50
    max_clangd_threads: int = 8
    shared_cache_max_bytes: int = 512 * 1024 * 1024
    # SVF 配置（Phase 4+）
    svf_bin_dir: str = ""  # SVF 工具目录（含 wpa, saber 等）
    gclang_path: str = "gclang"  # gllvm 前端路径
    get_bc_path: str = "get-bc"  # gllvm 提取 bc 路径
    llvm_link_path: str = "llvm-link"
    svf_heap_limit_mb: int = 32768  # SVF 内存上限（默认 32GB）
    svf_timeout: Optional[float] = 1800.0  # null means no subprocess deadline.
    svf_groups_config: str = ""  # JSON file for multi-group bitcode linking
    svf_scope: str = "auto"  # full | auto | entry
    svf_entry_depth: int = 4
    svf_max_selected_tus: int = 200
    svf_fallback: str = "full"  # full | skip
    svf_always_include: List[str] = field(default_factory=list)
    svf_symbol_closure: bool = True
    svf_exclusive_pools: List[Dict[str, Any]] = field(default_factory=list)
    svf_shared_pools: List[Dict[str, Any]] = field(default_factory=list)
    # Java source structure plus optional graph/flow signal providers.
    java_structure_frontend: str = "auto"  # auto | spoon | javaparser | builtin
    java_structure_extractor_command: List[str] = field(default_factory=list)
    java_structure_db_path: str = ""
    java_signal_backends: List[str] = field(default_factory=lambda: ["sootup", "wala", "joern"])
    java_signal_provider_commands: Dict[str, List[str]] = field(default_factory=dict)
    lazy_bitcode: bool = False
    compile_flags: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.backend = str(self.backend or "regex").strip().lower().replace("-", "_")
        if self.clang_frontend not in {"auto", "batch", "lsp"}:
            raise ValueError("indexing.clang.frontend must be auto, batch, or lsp")
        self.java_structure_frontend = (
            str(self.java_structure_frontend or "auto").strip().lower().replace("-", "_")
        )
        if self.java_structure_frontend not in {"auto", "spoon", "javaparser", "builtin"}:
            raise ValueError(
                "indexing.java.structure_frontend must be auto, spoon, javaparser, or builtin"
            )
        self.java_signal_backends = _normalized_name_list(self.java_signal_backends)
        self.java_signal_provider_commands = {
            str(key)
            .strip()
            .lower()
            .replace("-", "_"): [str(part) for part in value if str(part).strip()]
            for key, value in self.java_signal_provider_commands.items()
            if str(key).strip() and isinstance(value, list)
        }
        self.svf_timeout = _optional_positive_seconds(self.svf_timeout, 1800.0)


def _normalized_name_list(values: Any) -> List[str]:
    result: List[str] = []
    for value in values or []:
        name = str(value).strip().lower().replace("-", "_")
        if name and name not in result:
            result.append(name)
    return result


def balanced_investigation_budget(
    severity: str, missing_count: int, disputed: bool, *, no_evidence_gain: bool = False
) -> tuple[int, int]:
    """Return the round ceiling and advisory cumulative token budget for one V3 session."""
    if disputed:
        # A local rejection can target the wrong exit or miss a caller contract.
        return 30, 900_000
    if severity == "critical":
        return 24, 700_000
    # With no named gap, a stalled V1 has no targeted next lookup.
    extended = missing_count >= 2 or (missing_count == 0 and no_evidence_gain)
    if severity not in {"medium", "low"}:
        return (24, 700_000) if extended else (20, 600_000)
    return (22, 600_000) if extended else (14, 350_000)


@dataclass
class AnalysisConfig:
    """Configuration for analysis behavior."""

    max_recursion_depth: int = 3
    max_function_lines: int = 500
    max_tool_iterations: int = 50
    snapshot_dir: str = ".zscope/snapshots"
    enable_snapshot_cache: bool = True
    validation_cache_entries: int = 4096
    user_config_db: str = (
        ""  # Path to user config workbook or directory, defaults to {snapshot_dir}/
    )
    enable_global_model: bool = False  # Batch-level global premodel/model_entry replacement.
    max_premodel_depth: int = 3  # Callee recursive pre-modeling max depth
    semantic_model_max_rounds: int = 3  # Frozen-contract rounds for recursive components
    max_premodel_callees: int = 20  # Max callees to expand per level
    trivial_function_max_lines: int = 5  # Skip modeling if function <= this many valid lines
    # Scan-time LLM classification of unknown lightweight wrapper callees
    # (user-defined risk interfaces without name hints).  Enabled by default in
    # every scan depth because the resulting roles feed rule-facing semantics.
    llm_interface_inference: bool = True
    llm_interface_inference_budget: int = 50  # Max LLM interface classifications per scan.
    # Optional LLM supplement that adds a user-facing Chinese explanation on
    # top of LLM-free deterministic validation decisions (confirmed by proof,
    # audit observations, evidence conflicts).  The deterministic verdict and
    # reasoning stay authoritative; the model only rewrites the explanation.
    llm_decision_explanation: bool = True
    llm_decision_explanation_budget: int = 50  # Max explanation calls per scan.
    workflow_name: str = "default"
    enable_subagent_workers: bool = False
    active_investigation_timeout_seconds: float = 120.0
    # Bounded Active Discovery controls (deep preset only; fast/balanced ignore these).
    active_discovery_max_units: int = 96
    active_discovery_max_function_units: int = 64
    active_discovery_max_feature_units: int = 24
    active_discovery_max_module_units: int = 8
    active_discovery_max_iterations: int = 8
    active_discovery_leaf_max_iterations: int = 4
    active_discovery_soft_token_budget: int = 15_000_000
    active_discovery_max_candidates: int = 60
    active_discovery_max_candidates_per_unit: int = 3
    semantic_snapshot_candidate_mode: str = "off"
    semantic_model_demand_mode: str = "off"
    # V01 controlled dynamic reproduction (ASAN/TSAN harness execution).  Internal
    # experiment: it is never exposed through public project YAML.  ``off`` keeps
    # the shipped scan inert, ``shadow`` records provider metadata without
    # granting confirmation authority, ``on`` lets a fully qualified witness
    # reach the shared adjudication.
    dynamic_reproduction_mode: str = "off"
    dynamic_reproduction_required_replays: int = 2
    dynamic_reproduction_max_replays: int = 3
    dynamic_reproduction_timeout_seconds: int = 30
    # One wall-clock deadline for the whole verification (authorized build plus
    # every run); per-process timeouts cannot stretch the authorization.
    dynamic_reproduction_deadline_seconds: int = 900
    dynamic_reproduction_memory_limit_mb: int = 512
    dynamic_reproduction_isolation: str = "process"
    max_subagent_tickets: int = 4
    subagent_max_turns: int = 20  # Per-ticket tool/LLM turn budget for focused workers.
    request_deadline_seconds: Optional[float] = 120.0
    validation_deadline_seconds: Optional[float] = 600.0
    subagent_ticket_timeout: Optional[float] = 300.0
    entry_deadline_seconds: Optional[float] = 1800.0
    scan_deadline_seconds: Optional[float] = None
    budget_exhaustion_policy: str = "observe"
    subagent_spawn_allowlist: List[str] = field(default_factory=lambda: ["deep_worker"])
    subagent_skill_llm_refs: Dict[str, str] = field(default_factory=dict)
    subagent_skill_efforts: Dict[str, str] = field(default_factory=dict)
    tool_audit_log: str = ""  # Optional JSONL audit sink for tool/MCP policy events.
    # Escalation-ladder rungs; historical plan Phase 4:
    # docs/archive/design-plans/balanced_confirmed_tp_plan.md
    # All default to off so the shipped pipeline behavior is unchanged; pilots
    # enable them individually so each rung's TP contribution stays measurable.
    validation_v1_thinking_mode: str = "default"
    validation_v3_selection_policy: str = "all"
    # Set False only for R1-only reference runs (plan M5 differential rows).
    validation_v3_reattempt: bool = True
    validation_v2b_adjudication: bool = False
    validation_review_protocol: bool = False
    # M4': compiler-checked review claims (deterministic reject proofs minted
    # from the fact store).  Tri-state like the guards above: ``None`` enables
    # it for ``balanced`` scans only.  Even when depth-enabled, the feature
    # auto-disables when the compile_commands driver is not bound to the fact
    # compiler (see CompleteFactStore.driver_bound).
    validation_checked_proofs: Optional[bool] = None
    validation_positive_case: bool = False
    validation_related_findings: bool = False
    validation_review_checkpoint: bool = False
    # Explicitly demote heuristic source lifecycle proofs when requested.
    validation_demote_source_lifecycle_confirm: Optional[bool] = None

    def __post_init__(self) -> None:
        self.validation_cache_entries = _bounded_cache_entries(
            self.validation_cache_entries,
            4096,
        )
        self.request_deadline_seconds = _optional_positive_seconds(
            self.request_deadline_seconds, 120.0
        )
        self.validation_deadline_seconds = _optional_positive_seconds(
            self.validation_deadline_seconds, 600.0
        )
        self.subagent_ticket_timeout = _optional_positive_seconds(
            self.subagent_ticket_timeout, 300.0
        )
        self.entry_deadline_seconds = _optional_positive_seconds(
            self.entry_deadline_seconds, 1800.0
        )
        self.scan_deadline_seconds = _optional_positive_seconds(self.scan_deadline_seconds, None)
        self.budget_exhaustion_policy = _normalize_budget_exhaustion_policy(
            self.budget_exhaustion_policy
        )
        if (
            isinstance(self.active_investigation_timeout_seconds, bool)
            or not isinstance(self.active_investigation_timeout_seconds, (int, float))
            or not math.isfinite(self.active_investigation_timeout_seconds)
            or self.active_investigation_timeout_seconds <= 0
        ):
            raise ValueError("active_investigation_timeout_seconds must be finite and positive")
        self.active_investigation_timeout_seconds = float(self.active_investigation_timeout_seconds)
        for name in (
            "active_discovery_max_units",
            "active_discovery_max_function_units",
            "active_discovery_max_feature_units",
            "active_discovery_max_module_units",
            "active_discovery_max_iterations",
            "active_discovery_leaf_max_iterations",
        ):
            value = getattr(self, name)
            if type(value) is not int or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        for name in (
            "active_discovery_soft_token_budget",
            "active_discovery_max_candidates",
            "active_discovery_max_candidates_per_unit",
        ):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        for name in ("semantic_snapshot_candidate_mode", "semantic_model_demand_mode"):
            mode = getattr(self, name)
            if not isinstance(mode, str) or mode not in {"off", "shadow"}:
                raise ValueError(f"{name} must be 'off' or 'shadow'")
        dynamic_reproduction_mode = self.dynamic_reproduction_mode
        if (
            not isinstance(dynamic_reproduction_mode, str)
            or dynamic_reproduction_mode not in {"off", "shadow", "on"}
        ):
            raise ValueError("dynamic_reproduction_mode must be 'off', 'shadow' or 'on'")
        for name in (
            "dynamic_reproduction_required_replays",
            "dynamic_reproduction_max_replays",
        ):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= 16:
                raise ValueError(f"{name} must be an integer from 1 to 16")
        if self.dynamic_reproduction_max_replays < self.dynamic_reproduction_required_replays:
            raise ValueError(
                "dynamic_reproduction_max_replays must be >= dynamic_reproduction_required_replays"
            )
        if (
            type(self.dynamic_reproduction_timeout_seconds) is not int
            or not 1 <= self.dynamic_reproduction_timeout_seconds <= 3600
        ):
            raise ValueError(
                "dynamic_reproduction_timeout_seconds must be an integer from 1 to 3600"
            )
        if (
            type(self.dynamic_reproduction_deadline_seconds) is not int
            or not 1 <= self.dynamic_reproduction_deadline_seconds <= 86400
        ):
            raise ValueError(
                "dynamic_reproduction_deadline_seconds must be an integer from 1 to 86400"
            )
        dynamic_reproduction_isolation = self.dynamic_reproduction_isolation
        if (
            not isinstance(dynamic_reproduction_isolation, str)
            or dynamic_reproduction_isolation not in {"process", "user_net_namespace"}
        ):
            raise ValueError(
                "dynamic_reproduction_isolation must be 'process' or 'user_net_namespace'"
            )
        self.llm_decision_explanation = bool(self.llm_decision_explanation)
        try:
            self.llm_decision_explanation_budget = max(0, int(self.llm_decision_explanation_budget))
        except (TypeError, ValueError):
            self.llm_decision_explanation_budget = 50
        if self.validation_v1_thinking_mode not in {"default", "low", "disabled"}:
            raise ValueError("invalid validation_v1_thinking_mode")
        if self.validation_v3_selection_policy not in {"all", "closable_or_high_risk"}:
            raise ValueError("invalid validation_v3_selection_policy")
        self.validation_v3_reattempt = bool(self.validation_v3_reattempt)
        self.validation_v2b_adjudication = bool(self.validation_v2b_adjudication)
        self.validation_review_protocol = bool(self.validation_review_protocol)
        # tri-state (None = depth-scoped): no bool coercion here
        self.validation_positive_case = bool(self.validation_positive_case)
        self.validation_related_findings = bool(self.validation_related_findings)
        self.validation_review_checkpoint = bool(self.validation_review_checkpoint)


@dataclass
class SemanticDedupConfig:
    """Configuration for final-report semantic duplicate handling."""

    enabled: bool = True
    llm_enabled: bool = False
    llm_confidence_threshold: float = 0.85
    max_cluster_size: int = 8


@dataclass
class ReportingConfig:
    """Configuration for report assembly and presentation."""

    semantic_dedup: SemanticDedupConfig = field(default_factory=SemanticDedupConfig)


@dataclass
class RulesConfig:
    """Versioned external rule-pack configuration."""

    packs: List[str] = field(default_factory=list)
    providers: List[str] = field(default_factory=list)
    enabled_ids: List[str] = field(default_factory=list)
    disabled_ids: List[str] = field(default_factory=list)


@dataclass
class ProjectConfig:
    """Configuration for the C/C++ or Java project being analyzed."""

    project_root: Path
    project_id: str = ""
    target_id: str = ""
    language: str = "auto"
    entry_function: Optional[str] = None
    entry_file_path: Optional[str] = None
    entry_signature: Optional[str] = None
    agents: List[AgentConfig] = field(default_factory=list)
    compile_commands_path: Optional[Path] = None
    entry_functions_list: Optional[Path] = None  # Path to JSON file for batch mode
    entry_diff_focus: Optional[Dict[str, Any]] = None
    entry_exposure: Optional[str] = None
    user_config_file: Optional[Path] = None
    # The only human-maintained C/C++ semantic authority.  The legacy
    # ``user_config_file`` remains on the internal model solely so the
    # explicit XLSX -> YAML migration command can read old projects; scanners
    # never compile effects from that workbook.
    semantics_file: Optional[Path] = None
    include_paths: List[str] = field(default_factory=list)
    exclude_paths: List[str] = field(default_factory=list)
    entry_discovery: EntryDiscoveryConfig = field(default_factory=EntryDiscoveryConfig)
    diff_impact: DiffImpactConfig = field(default_factory=DiffImpactConfig)
    wiki: WikiConfig = field(default_factory=WikiConfig)
    review_memory: ReviewMemoryConfig = field(default_factory=ReviewMemoryConfig)

    def __post_init__(self):
        self.project_root = Path(self.project_root).resolve()
        self.project_id = str(self.project_id or self.project_root.name or "project").strip()

        self.language = normalize_project_language(self.language)
        if self.language == "auto":
            self.language = detect_project_language(self.project_root)
        # Resolve include/exclude paths relative to the single project root
        resolved_includes = []
        for p in self.include_paths or []:
            path_obj = Path(p)
            if not path_obj.is_absolute():
                resolved_includes.append((self.project_root / path_obj).absolute())
            else:
                resolved_includes.append(path_obj.absolute())
        self.include_paths = resolved_includes

        resolved_excludes = []
        for p in self.exclude_paths or []:
            path_obj = Path(p)
            if not path_obj.is_absolute():
                resolved_excludes.append((self.project_root / path_obj).absolute())
            else:
                resolved_excludes.append(path_obj.absolute())
        self.exclude_paths = resolved_excludes

        # Resolve compile_commands_path:
        #   1. 显式配置 → 相对路径基于 project_root 解析
        #   2. 自动发现 → 仅查找唯一 project_root
        if self.compile_commands_path:
            self.compile_commands_path = Path(self.compile_commands_path)
            if not self.compile_commands_path.is_absolute():
                self.compile_commands_path = (
                    self.project_root / self.compile_commands_path
                ).resolve()
            else:
                self.compile_commands_path = self.compile_commands_path.resolve()
        else:
            candidate = self.project_root / "compile_commands.json"
            if candidate.exists():
                self.compile_commands_path = candidate

        # Resolve entry_functions_list path relative to project root
        if self.entry_functions_list:
            if not Path(self.entry_functions_list).is_absolute():
                self.entry_functions_list = (
                    self.project_root / self.entry_functions_list
                ).resolve()
            else:
                self.entry_functions_list = Path(self.entry_functions_list).resolve()

        if self.user_config_file:
            user_config_file = Path(self.user_config_file)
            if not user_config_file.is_absolute():
                user_config_file = self.project_root / user_config_file
            self.user_config_file = user_config_file.resolve()

        if self.semantics_file:
            semantics_file = Path(self.semantics_file)
            if not semantics_file.is_absolute():
                semantics_file = self.project_root / semantics_file
            self.semantics_file = semantics_file.resolve()

        if self.entry_discovery.search_root:
            # 相对 search_root 固定基于 project_root 解析（CLI / Web / MCP 共用同一条规则）。
            search_root = Path(self.entry_discovery.search_root)
            if not search_root.is_absolute():
                search_root = self.project_root / search_root
            search_root = search_root.resolve()
            if not search_root.is_dir():
                raise ValueError(
                    f"project.entry_discovery.search_root is not a directory: {search_root}"
                )
            self.entry_discovery.search_root = search_root


@dataclass
class ZScopeConfig:
    """Main configuration container."""

    llm: LLMConfig
    llms: Dict[str, LLMConfig]
    indexing: IndexingConfig
    analysis: AnalysisConfig
    project: ProjectConfig
    scan: ScanConfig = field(default_factory=ScanConfig)
    concurrency: ConcurrencyConfig = field(default_factory=ConcurrencyConfig)
    reporting: ReportingConfig = field(default_factory=ReportingConfig)
    rules: RulesConfig = field(default_factory=RulesConfig)
    runtime_provenance: RuntimeSpecProvenance = field(default_factory=RuntimeSpecProvenance)
    user_config_version: int = 3
    # Formal public model attached by the loader. Internal programmatic
    # configurations may leave it None. Excluded
    # from repr/equality because it carries the full LLM profile table.
    user_config_v3: Optional[UserConfigV3] = field(default=None, repr=False, compare=False)
    # Populated by the shared rule preflight before any indexer, external tool,
    # or LLM is started.  These are internal runtime objects rather than public
    # YAML fields, so they intentionally do not appear on ``UserConfigV3``.
    effective_rules: Any = field(default=None, repr=False, compare=False)
    rule_catalog_provenance: Any = field(default=None, repr=False, compare=False)
    rule_validation_warnings: List[str] = field(default_factory=list, repr=False)
    # One process-local usage ledger is shared by every LLM profile in a scan.
    # It is intentionally excluded from equality/serialization and is created
    # at the effective-config boundary.
    scan_token_usage_ledger: Any = field(default=None, repr=False, compare=False)
    config_path: Optional[Path] = field(default=None, repr=False, compare=False)
    adaptive_spec: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)


@dataclass
class RuntimeSpec:
    analysis: AnalysisConfig
    reporting: ReportingConfig
    agents: List[RuntimeAgentConfig]
    knowledge_db_path: str
    snapshot_dir: str
    default_user_config_file: str
    provenance: RuntimeSpecProvenance


EffectiveConfig = ZScopeConfig


class ConfigLoader:
    """Load the strict public v3 configuration and bundled runtime specification."""

    DEFAULT_CONFIG_LOCATIONS = ["./zscope.yaml"]

    @staticmethod
    def load(
        config_path: Optional[str] = None,
        *,
        scan_depth: Optional[str] = None,
        read_only: bool = False,
    ) -> ZScopeConfig:
        from .support import apply_scan_overrides
        from .v3 import compose_effective_config, parse_user_config_v3
        from ..framework.llm_usage import ScanTokenUsageLedger
        from ..orchestration.rollout import apply_persisted_rollout_policy
        from ..rules.extensions import preflight_rules

        model = parse_user_config_v3(config_path)
        if os.environ.get("ZSCOPE_STATIC_JOB") == "1" and model.scan.reproduction != "off":
            from dataclasses import replace
            model = replace(model, scan=replace(model.scan, reproduction="off"))
        config = compose_effective_config(model)
        apply_scan_overrides(
            config,
            scan_depth=scan_depth,
        )
        if read_only:
            # Cached MCP does not execute providers, apply rollout control, or
            # create usage state. Public Config v3 parsing remains strict.
            return config
        from ..common.layout import (
            ensure_project_state_dir,
            normalize_legacy_relpath,
            read_project_meta,
            record_project_origin,
        )
        from ..common.layout_migrate import migrate_legacy_layout

        project_root = Path(config.project.project_root)
        if project_root.is_dir():
            raw_cc_init = getattr(config.project, "compile_commands_path", None)
            raw_sem_init = getattr(config.project, "semantics_file", None)
            migrate_legacy_layout(
                project_root,
                config_path=config.config_path,
                compile_commands_path=Path(raw_cc_init) if raw_cc_init else None,
                semantics_yaml=Path(raw_sem_init) if raw_sem_init else None,
            )
            prior_meta = read_project_meta(project_root)
            origin_root_raw = str(prior_meta.get("origin_root") or "").strip()
            raw_cc = getattr(config.project, "compile_commands_path", None)
            if raw_cc and Path(raw_cc).is_file():
                from ..retrieval.portable_identity import relocate_compile_commands

                effective_db, reloc_report = relocate_compile_commands(
                    Path(raw_cc),
                    project_root,
                    origin_root=Path(origin_root_raw) if origin_root_raw else None,
                )
                if reloc_report.get("relocated"):
                    config.project.compile_commands_path = effective_db
                    config.adaptive_spec["relocation_report"] = reloc_report
                    logging.getLogger(__name__).info(
                        "检测到项目路径变化（%s -> %s），已自动生成重定位编译数据库副本（适配 %d 条，跳过不可移植 %d 条）。",
                        reloc_report.get("origin_root"),
                        project_root,
                        reloc_report.get("relocated_entries", 0),
                        reloc_report.get("non_portable_entries", 0),
                    )
            wiki_cfg = getattr(config.project, "wiki", None)
            if wiki_cfg is not None:
                for attr in ("state_dir", "imports_dir"):
                    val = str(getattr(wiki_cfg, attr, "") or "")
                    mapped = normalize_legacy_relpath(val)
                    if mapped != val and not (project_root / val).exists():
                        setattr(wiki_cfg, attr, mapped)
            ensure_project_state_dir(project_root)
            record_project_origin(project_root)
        apply_persisted_rollout_policy(config)
        usage_event_path = Path(config.analysis.snapshot_dir) / (
            f"llm_usage_events_{uuid.uuid4().hex}.jsonl"
        )
        config.scan_token_usage_ledger = ScanTokenUsageLedger(
            depth=config.scan.depth, event_sink_path=usage_event_path
        )
        # One shared preflight is deliberately part of configuration loading:
        # every CLI, Web, MCP, batch, and doctor entry point must reject an
        # invalid rule universe before constructing CodeIndex or invoking an
        # external tool/LLM.  ``Analyzer`` repeats this defensively for direct
        # third-party construction with an in-memory config.
        preflight_rules(config)
        return config
