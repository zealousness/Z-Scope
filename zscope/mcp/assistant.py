"""Project-bound assistant tools served alongside the project picker."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    from ..web.projects import ProjectLibrary
from urllib.parse import urlencode

DEFAULT_PROBE_TIMEOUT_SECONDS = 60
MIN_PROBE_TIMEOUT_SECONDS = 3
MAX_PROBE_TIMEOUT_SECONDS = 600

# A leading question mark marks optional arguments in the MCP discovery schema.
ARGUMENTS = {
    "projects.list": "",
    "projects.browse": "?path",
    "projects.overview": "path",
    "projects.open": "path",
    "projects.create": "directory language ?filename ?target_id ?compile_commands ?preset",
    "workspace.read_files": "paths",
    "onboard.inspect": "",
    "llm.configure": "?profiles ?env ?llm_profiles ?vision_llm_ref",
    "config.get": "?include_schema ?include_reference",
    "config.probe_llm": "?profile ?timeout_seconds",
    "config.apply": "?config ?patch",
    "config.prepare": "",
    "entries.preview_patterns": "patterns ?search_root",
    "jobs.list": "?status ?limit ?offset",
    "schedules.list": "",
    "schedules.create": "request_id scan_depth end_mode ?start_at ?stop_at ?daily_window ?maintain",
    "schedules.cancel": "schedule_id base_revision request_id ?stop_running",
    "build.preflight": "level ?scan_depth",
    "build.diagnostics": "?scan_depth",
    "build.run_compile_db": "command ?directory ?append",
    "build.record_links": "?command ?cmake_link_file ?directory",
    "scan.plan": "?scan_depth ?diff_base ?diff_head ?diff_paths ?maintain",
    "scan.run": "request_id ?scan_depth ?stop_at ?diff_base ?diff_head ?diff_paths ?maintain",
    "scan.status": "job_id ?log_tail_bytes",
    "scan.events": "job_id ?after_seq",
    "scan.result": "job_id",
    "findings.list": "?job_id ?view ?path_prefix ?function ?severity ?acceptance ?validation_status ?category ?query ?page ?limit",
    "findings.detail": "issue_id ?report_id ?job_id ?build_context_id ?view",
    "wiki.overview": "",
    "wiki.enable": "",
    "wiki.import_files": "paths ?doc_kind ?scope_paths",
    "wiki.import_markdown": "filename markdown ?doc_kind ?scope_paths",
    "wiki.update_import": "import_id ?enabled ?title",
    "wiki.remove_import": "import_id",
    "wiki.brief": "",
    "wiki.set_brief_overrides": "human_overrides",
    "wiki.rebuild": "",
    "wiki.rebuild_status": "",
    "wiki.search": "query ?doc_kind ?module_hint ?offset ?limit",
    "review_memory.overview": "",
    "review_memory.enable": "",
    "review_memory.records": "?status",
    "review_memory.clarify": "review_id rebuttal",
    "review_memory.overturn": "report_id issue_id build_context_id ?reason",
    "review_memory.patterns": "",
    "review_memory.promote": "pattern_id target ?destination ?suggestion_version",
    "findings.feedback": "items ?job_id",
    "findings.disposition": "report_id issue_id action base_revision base_context_revision ?reason ?expires_at ?duplicate_of ?job_id",
    "findings.business_review": "report_id issue_id context_revision answers ?job_id",
    "scan.cancel": "job_id base_revision request_id",
    "scan.resume": "job_id base_revision request_id",
    "semantics.status": "",
    "semantics.initialize": "",
    "semantics.search_symbols": "?q ?page",
    "semantics.entries": "?state ?q ?page ?decision ?category ?kind",
    "semantics.entry_detail": "collection id",
    "semantics.run_task": "mode version request_id",
    "semantics.task_status": "id ?cursor",
    "semantics.declare_none": "version ?evidence_version",
    "semantics.declare_primitive": "version inventory_version symbol_id role ?evidence_version ?carrier ?argument ?members ?dereference ?condition ?resource_family ?pairs ?lock_mode ?replace",
    "semantics.declare_primitives": "version inventory_version items ?evidence_version",
    "semantics.skip": "reason ?version",
    "semantics.review": "items version evidence_version ?preview",
    "semantics.review_recommendations": "items version evidence_version",
    "semantics.promote_recommendations": "items version evidence_version",
    "semantics.confirm_review": "review_id",
    "semantics.complete": "version evidence_version",
}
TYPES = {
    "command": "array",
    "config": "object",
    "patch": "object",
    "profiles": "object",
    "llm_profiles": "object",
    "include_schema": "boolean",
    "include_reference": "boolean",
    "preview": "boolean",
    "items": "array",
    "answers": "array",
    "limit": "integer",
    "offset": "integer",
    "patterns": "array",
    "diff_paths": "array",
    "maintain": "boolean",
    "paths": "array",
    "scope_paths": "array",
    "human_overrides": "array",
    "enabled": "boolean",
    "replace": "boolean",
    "append": "boolean",
    "daily_window": "object",
    "stop_running": "boolean",
    "timeout_seconds": "number",
    **dict.fromkeys(
        (
            "page",
            "cursor",
            "argument",
            "dereference",
            "after_seq",
            "base_revision",
            "log_tail_bytes",
        ),
        "integer",
    ),
}
SEMANTICS_GET = {
    "status": "",
    "search_symbols": "/symbols",
    "entries": "/entries",
    "entry_detail": "/entry",
    "task_status": "/task",
}
SEMANTICS_POST = {
    "declare_primitive": "/primitive",
    "declare_primitives": "/primitives",
    "declare_none": "/declare",
    "skip": "/skip",
    "run_task": "/tasks",
    "complete": "/complete",
    "initialize": "/initialize",
}


def _schema(name: str) -> dict[str, Any]:
    args = ARGUMENTS[name].split()
    if not name.startswith("projects."):
        args.insert(0, "project_id")
    props: dict[str, Any] = {}
    for arg in args:
        key = arg.lstrip("?")
        props[key] = {"type": TYPES.get(key, "string")}
        if key == "env":
            props[key] = {
                "oneOf": [
                    {"type": "string"},
                    {"type": "object", "additionalProperties": {"type": "string"}},
                ]
            }
        elif props[key]["type"] == "array":
            props[key]["items"] = {"type": "object" if key in {"items", "answers"} else "string"}
    if "doc_kind" in props:
        from ..wiki.ingestion.registry import DOC_KINDS

        props["doc_kind"]["enum"] = list(DOC_KINDS)
    if "scan_depth" in props:
        props["scan_depth"]["enum"] = ["fast", "balanced", "deep"]
    for timestamp in ("start_at", "stop_at"):
        if timestamp in props:
            props[timestamp]["description"] = "ISO 8601 timestamp with an explicit UTC offset."
    if "diff_head" in props:
        props["diff_head"]["description"] = (
            "Target Git ref (default 'HEAD'). Pass 'WORKTREE' to compare diff_base against "
            "uncommitted working-tree changes (staged, unstaged, and untracked source files)."
        )
    if name == "projects.create":
        props["language"]["enum"] = ["c_cpp", "java"]
        props["preset"]["enum"] = ["fast", "balanced", "deep"]
        props["preset"]["description"] = "Java supports fast only."
        props["compile_commands"]["description"] = "C/C++ compile database path relative to directory."
    elif name == "jobs.list":
        from ..orchestration.jobs.models import JOB_STATUSES

        props["status"]["enum"] = list(JOB_STATUSES)
        props["limit"].update(minimum=1, maximum=100, default=20)
        props["offset"].update(minimum=0, default=0)
    elif name == "build.preflight":
        props["level"]["enum"] = ["quick", "deep"]
    elif name == "schedules.create":
        props["end_mode"]["enum"] = ["complete", "deadline"]
        props["daily_window"].update(
            required=["timezone", "start", "end"],
            properties={
                "timezone": {"type": "string", "description": "IANA zone, e.g. Asia/Taipei."},
                "start": {"type": "string", "description": "Local HH:MM."},
                "end": {"type": "string", "description": "Local HH:MM, exclusive."},
            },
            additionalProperties=False,
        )
    elif name == "semantics.run_task":
        props["mode"]["enum"] = ["inventory", "discovery"]
    elif name == "semantics.entries":
        from ..config.api_directory import CATEGORIES, KINDS

        props["category"].update(enum=list(CATEGORIES), description="API documentation section.")
        props["kind"].update(enum=list(KINDS), description="Public entry type, including aliases.")
        props["decision"].update(
            enum=["registered", "ignored", "unreviewed"],
            description="Filter state=recommended or interfaces by human catalog decision.",
        )
    elif name in {"semantics.review_recommendations", "semantics.promote_recommendations"}:
        from ..config.catalog_reviews import (
            DECISIONS,
            HANDLE_CLOSE_ON_ERROR,
            HANDLE_VALIDITY_KINDS,
            OWNERSHIP_KINDS,
            PROMOTE_ACTIONS,
            PROTOCOLS,
            RECLAMATION_SCOPES,
            RELEASE_SEMANTICS,
            SUCCESS_CONDITIONS,
        )

        protocol_spec_schema = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "ownership_domain": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "kind": {"type": "string", "enum": list(OWNERSHIP_KINDS)},
                        "domain_name": {"type": "string"},
                        "acquire_param_index": {"type": ["integer", "null"], "minimum": 0},
                        "release_param_index": {"type": ["integer", "null"], "minimum": 0},
                        "global_name": {"type": "string"},
                        "same_instance_required": {"type": "boolean"},
                    },
                },
                "acquire_carrier": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "kind": {"type": "string", "enum": ["return", "output_argument"]},
                        "argument_index": {"type": ["integer", "null"], "minimum": 0},
                    },
                },
                "release_carrier": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "kind": {"type": "string", "enum": ["argument", "domain_only"]},
                        "argument_index": {"type": ["integer", "null"], "minimum": 0},
                    },
                },
                "success_condition": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "kind": {"type": "string", "enum": list(SUCCESS_CONDITIONS)},
                        "invalid_value": {"type": ["integer", "null"]},
                    },
                },
                "handle_validity": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "kind": {"type": "string", "enum": list(HANDLE_VALIDITY_KINDS)},
                        "invalid_value": {"type": ["integer", "null"]},
                        "close_on_error": {"type": "string", "enum": list(HANDLE_CLOSE_ON_ERROR)},
                    },
                },
                "reclamation_scope": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "kind": {"type": "string", "enum": list(RECLAMATION_SCOPES)},
                        "retains_container": {"type": "boolean"},
                        "invalidates_borrowed_pointers": {"type": "boolean"},
                    },
                },
                "release_semantics": {"type": "string", "enum": list(RELEASE_SEMANTICS)},
            },
        }
        common_props = {
            "key": {"type": "string", "description": "Use pair_reviews[].key or relation_reviews[].key (api:<id>) from entries."},
            "row_version": {"type": "string"},
            "protocol": {"type": "string", "enum": list(PROTOCOLS)},
            "condition": {"type": "string"},
            "note": {"type": "string"},
            "protocol_spec": protocol_spec_schema,
        }
        if name == "semantics.review_recommendations":
            props["items"].update(
                minItems=1,
                maxItems=100,
                items={
                    "type": "object",
                    "required": ["key", "row_version", "decision"],
                    "additionalProperties": False,
                    "properties": {
                        **common_props,
                        "custom_label": {"type": "string", "maxLength": 64,
                                         "description": "User-selected project category for a custom directory relation."},
                        "decision": {"type": "string", "enum": list(DECISIONS)},
                    },
                },
            )
        else:
            props["items"].update(
                minItems=1,
                maxItems=100,
                items={
                    "type": "object",
                    "required": ["key", "row_version", "action"],
                    "additionalProperties": False,
                    "properties": {
                        **common_props,
                        "action": {"type": "string", "enum": list(PROMOTE_ACTIONS)},
                    },
                },
            )
    elif name == "semantics.review":
        props["preview"].update(
            enum=[True],
            description="Must be true. Direct writes are disabled. Use the returned confirmation.",
        )
        props["items"].update(
            minItems=1,
            maxItems=100,
            items={
                "type": "object",
                "required": ["collection", "id", "row_version", "decision"],
                "properties": {
                    "collection": {"type": "string"},
                    "id": {"type": "string"},
                    "row_version": {"type": "string"},
                    "decision": {"type": "string", "enum": ["confirmed", "rejected", "pending"]},
                    "reason": {"type": "string", "description": "Required when rejecting."},
                    "cases": {"type": "array", "items": {"type": "object"},
                              "description": "Explicit conditions for a confirmed interface."},
                },
            },
        )
    elif name == "semantics.declare_primitives":
        single = _schema("semantics.declare_primitive")
        fields = single["properties"]
        for common in ("project_id", "version", "inventory_version", "evidence_version"):
            fields.pop(common)
        props["items"].update(
            minItems=1,
            maxItems=100,
            items={
                "type": "object",
                "properties": fields,
                "required": [key for key in single["required"] if key in fields],
                "additionalProperties": False,
            },
        )
    elif name == "semantics.declare_primitive":
        from ..config.api_directory import ROLE_SECTIONS

        props["role"].update(
            enum=[role for roles in ROLE_SECTIONS.values() for role in roles],
            description="Executable primitive role across memory, objects, handles, locks, sync, threads, callbacks, data and system categories.",
        )
        props["carrier"].update(
            enum=["return", "argument"],
            description="Carrier root (defaults to 'return' for allocator/calloc/reallocator/io_acquire, 'argument' for other roles).",
        )
        props["condition"].update(
            enum=["always", "return_nonnull", "return_zero", "return_nonnegative", "return_nonzero"],
            description="Activation condition (default 'always').",
        )
        props["lock_mode"].update(
            enum=["exclusive", "shared"],
            description="Optional lock mode for role=lock (defaults to 'exclusive').",
        )
        props["pairs"]["description"] = (
            "Comma-separated paired interface IDs (e.g. 'project:primitive:...' or 'builtin:free')."
        )
        props["replace"]["description"] = (
            "Set true to update an existing pending unbound primitive declaration for the same symbol_id."
        )
    elif name == "semantics.skip":
        props["reason"].update(
            enum=["user_declined_discovery"],
            description="Pass 'user_declined_discovery' only after the user explicitly declines primitive discovery.",
        )
    elif name == "llm.configure":
        from ..config.v3 import public_json_schema

        v3_schema = public_json_schema()
        props["profiles"].update(
            additionalProperties=v3_schema["properties"]["llms"]["additionalProperties"],
            description=(
                "Map of profile name (e.g. 'default', 'modeling', 'validator_pool', 'wiki_compiler', 'review_memory', 'vision') "
                "to a profile object. Prefer 'providers' (list of unique base_url entries, each with api_key or api_keys and models "
                "where each model is a string or {id, rate_limit_per_minute, max_concurrent_requests, context_window}, plus optional "
                "rate_limit_per_minute/max_concurrent_requests/supports_structured_output). Flat base_urls/models/api_key(s) + "
                "model_rate_limits_per_minute is also supported. Credentials and base_urls are stored in .zscope/env as ${VAR}."
            ),
        )
        props["llm_profiles"].update(
            **v3_schema["properties"]["scan"]["properties"]["llm_profiles"],
        )
        props["vision_llm_ref"]["description"] = (
            "Optional profile name (must declare supports_vision: true) bound to project.wiki.vision_llm_ref; "
            "pass empty string to clear."
        )
        props["env"]["description"] = (
            "Optional .env text or {VAR: value} map saved to .zscope/env."
        )
    if name == "wiki.import_files":
        props["paths"]["minItems"] = 1
    elif name == "wiki.search":
        props["query"].update(minLength=1, maxLength=500)
        props["module_hint"]["maxLength"] = 300
        props["offset"].update(minimum=0, default=0)
        props["limit"].update(minimum=1, maximum=100, default=25)
    if name == "findings.list":
        props["view"].update(enum=["with_needs_review", "default", "suppressed"], default="with_needs_review")
        props["page"].update(minimum=1, default=1)
        props["limit"].update(minimum=1, maximum=100, default=20)
    elif name == "findings.detail":
        props["view"].update(enum=["with_needs_review", "default", "suppressed"])
    elif name == "findings.feedback":
        props["items"].update(
            minItems=1,
            maxItems=50,
            items={
                "type": "object",
                "required": ["issue_id", "validation_status", "user_rebuttal"],
                "properties": {
                    k: {"type": "string"}
                    for k in ("report_id", "issue_id", "build_context_id", "validation_status", "user_rebuttal")
                },
                "additionalProperties": False,
            },
        )
    elif name == "review_memory.promote":
        props["target"]["enum"] = ["wiki_constraint", "project_semantics"]
        props["destination"]["enum"] = ["wiki_constraint", "project_brief", "project_semantics"]
    elif name == "findings.disposition":
        props["action"]["enum"] = ["duplicate", "risk_accept", "followup", "clear"]
    elif name == "config.get":
        props["include_schema"].update(
            default=False,
            description="Include the v3 JSON Schema when checking field names or types.",
        )
        props["include_reference"].update(
            default=False,
            description="Include the commented reference YAML for this project's language.",
        )
    elif name == "config.apply":
        props["patch"]["description"] = (
            "Preferred: partial v3 object deep-merged onto the saved zscope.yaml "
            "(preserves llms, wiki, review_memory, targets; null removes an optional key). "
            "Use zscope.llm.configure for API keys instead of writing plaintext secrets."
        )
        props["config"]["description"] = (
            "Complete public v3 document replacing zscope.yaml atomically."
        )
    elif name == "scan.status":
        props["log_tail_bytes"].update(
            minimum=0,
            maximum=32768,
            default=4096,
            description="Tail bytes to include from scanner.log (0 disables log_tail; default 4096).",
        )
    elif name == "config.probe_llm":
        props["profile"]["description"] = (
            "Profile name to probe (defaults to 'default'). Pass 'all' to probe every declared profile in llms."
        )
        props["timeout_seconds"].update(
            minimum=MIN_PROBE_TIMEOUT_SECONDS,
            maximum=MAX_PROBE_TIMEOUT_SECONDS,
            default=DEFAULT_PROBE_TIMEOUT_SECONDS,
        )
    return {
        "type": "object",
        "properties": props,
        "required": [a for a in args if not a.startswith("?")],
        "additionalProperties": False,
    }


def _inside(root: Path, raw: str) -> Path:
    target = (root / raw).resolve(strict=True)
    if not target.is_relative_to(root):
        raise ValueError("Path leaves the selected project")
    return target


def _resolve_inside(root: Path, raw: str) -> Path:
    resolved_root = root.resolve()
    target = (resolved_root / raw).resolve(strict=False)
    if not target.is_relative_to(resolved_root):
        raise ValueError("Path leaves the selected project")
    return target


def _read_job_log_tail(
    root: Path, job: dict[str, Any], max_bytes: int
) -> tuple[str, int] | None:
    if max_bytes <= 0:
        return None
    from ..common.layout import resolve_existing_or_new

    jobs_root = resolve_existing_or_new(root, ".zscope/jobs", ".zscope_jobs").resolve()
    for artifact in job.get("artifacts") or ():
        if not isinstance(artifact, dict) or artifact.get("kind") != "scanner_log":
            continue
        raw_path = artifact.get("path")
        if not isinstance(raw_path, str) or not raw_path:
            continue
        candidate = Path(raw_path)
        try:
            if candidate.is_symlink() or candidate.name != "scanner.log":
                continue
            resolved = candidate.resolve(strict=True)
            if not resolved.is_relative_to(jobs_root) or not resolved.is_file():
                continue
            with resolved.open("rb") as stream:
                size = os.fstat(stream.fileno()).st_size
                offset = max(0, size - max_bytes)
                stream.seek(offset)
                text = stream.read(max_bytes).decode("utf-8", errors="replace")
            if offset > 0 and "\n" in text:
                text = text.split("\n", 1)[1]
            return text, size
        except OSError:
            return None
    return None


def _probe(
    path: Path, profile: str = "default", timeout_seconds: float = DEFAULT_PROBE_TIMEOUT_SECONDS
) -> dict[str, Any]:
    import asyncio
    from concurrent.futures import ThreadPoolExecutor
    import httpx
    from ..config.config import ConfigLoader

    if not MIN_PROBE_TIMEOUT_SECONDS <= timeout_seconds <= MAX_PROBE_TIMEOUT_SECONDS:
        raise ValueError(
            f"timeout_seconds must be between {MIN_PROBE_TIMEOUT_SECONDS} and {MAX_PROBE_TIMEOUT_SECONDS}"
        )
    from ..retrieval.indexing_identity import file_digest
    from ..config.config import llm_credential_fingerprint

    config_digest = file_digest(path)
    loaded = ConfigLoader.load(str(path), read_only=True)
    if profile in {"all", "*"}:
        target_profiles = list(loaded.llms.keys())
    else:
        if profile not in loaded.llms:
            raise ValueError(
                f"Unknown LLM profile {profile!r}; declared profiles: {', '.join(sorted(loaded.llms))}"
            )
        target_profiles = [profile]

    credentials = sorted(
        {
            key
            for prof_name in target_profiles
            for _url, key in loaded.llms[prof_name].endpoint_slots
            if key
        },
        key=len,
        reverse=True,
    )

    def probe(pair: tuple[str, int, str, str, str]) -> dict[str, Any]:
        prof_name, slot, url, key, model = pair
        started = time.monotonic()
        endpoint = url.rstrip("/")
        if not endpoint.endswith("/chat/completions"):
            endpoint += "/chat/completions"
        row: dict[str, Any] = {
            "endpoint": url,
            "slot": slot,
            "quota_fingerprint": llm_credential_fingerprint(key),
            "profile": prof_name,
            "model": model,
            "reachable": False,
            "supports_structured_output": False,
            "ttft_ms": None,
        }
        payload = {
            "model": model,
            "messages": [{"role": "user", "content": 'Return JSON {"ok": true}'}],
            "max_tokens": 128,
        }

        async def measure() -> None:
            async with httpx.AsyncClient(timeout=timeout_seconds) as client:
                for streaming, structured in ((True, True), (False, True), (False, False)):
                    attempt = time.monotonic()
                    data = dict(payload)
                    if streaming:
                        data["stream"] = True
                    if structured:
                        data["response_format"] = {"type": "json_object"}
                    try:
                        async with client.stream(
                            "POST",
                            endpoint,
                            headers={"Authorization": "Bearer " + key},
                            json=data,
                        ) as response:
                            row["status"] = response.status_code
                            if response.status_code != 200:
                                async for part in response.aiter_bytes(chunk_size=1200):
                                    detail = part.decode("utf-8", errors="replace")
                                    for credential in credentials:
                                        detail = detail.replace(credential, "[redacted]")
                                    row["error_detail"] = detail[:300]
                                    break
                                if response.status_code in {400, 422}:
                                    continue
                                return
                            reasoning = False
                            if response.headers.get("Content-Type", "").startswith(
                                "text/event-stream"
                            ):
                                parts: list[str] = []
                                async for line in response.aiter_lines():
                                    if not line.startswith("data:"):
                                        continue
                                    event = line[5:].strip()
                                    if event == "[DONE]":
                                        break
                                    choices = json.loads(event).get("choices") or []
                                    delta = choices[0].get("delta", {}) if choices else {}
                                    token = delta.get("content")
                                    reasoning = reasoning or bool(delta.get("reasoning_content"))
                                    if (token or reasoning) and row["ttft_ms"] is None:
                                        row["ttft_ms"] = round((time.monotonic() - attempt) * 1000)
                                    if token:
                                        parts.append(token)
                                content = "".join(parts)
                            else:
                                await response.aread()
                                message = response.json()["choices"][0]["message"]
                                content = message.get("content")
                                reasoning = bool(message.get("reasoning_content"))
                            if not content and not reasoning:
                                raise ValueError("Empty completion")
                            supports = False
                            if structured and content:
                                try:
                                    supports = isinstance(json.loads(content), dict)
                                except ValueError:
                                    pass
                            row.update(reachable=True, supports_structured_output=supports)
                            row.pop("error_detail", None)
                            row.pop("error", None)
                            return
                    except (ValueError, TypeError, KeyError, IndexError) as exc:
                        row["error"] = type(exc).__name__

        try:
            asyncio.run(asyncio.wait_for(measure(), timeout=timeout_seconds))
        except (asyncio.TimeoutError, httpx.TimeoutException):
            row["error"] = "Timeout"
        except httpx.RequestError as exc:
            row["error"] = type(exc).__name__
        row["latency_ms"] = round((time.monotonic() - started) * 1000)
        return row

    pairs: list[tuple[str, int, str, str, str]] = []
    for prof_name in target_profiles:
        llm = loaded.llms[prof_name]
        if getattr(llm, "route_specs", None):
            for spec in llm.route_specs:
                pairs.append((prof_name, spec.slot_index, spec.base_url, spec.api_key, spec.model))
        else:
            for slot, (url, key) in enumerate(llm.endpoint_slots, start=1):
                for model in llm.models:
                    pairs.append((prof_name, slot, url, key, model))
    from ..retrieval.indexing_runtime import local_workers

    with ThreadPoolExecutor(max_workers=local_workers(4, len(pairs), 16)) as pool:
        measured = list(pool.map(probe, pairs))
    from ..common.layout import preflight_dir
    from ..retrieval.compile_commands_prepare import _lock
    from ..retrieval.indexing_identity import atomic_json

    directory = preflight_dir(path.parent, path)
    probed_set = set(target_profiles)
    with _lock(directory):
        marker = directory / "llm_probe.json"
        if file_digest(path) != config_digest:
            raise ValueError("Configuration changed during model probe")
        prior = json.loads(marker.read_bytes()) if marker.is_file() else {}
        previous = prior.get("probes", []) if prior.get("config_digest") == config_digest else []
        combined = [row for row in previous if row.get("profile", "default") not in probed_set]
        atomic_json(marker, {"config_digest": config_digest, "probes": combined + measured})
    return {"probes": measured}


class AssistantProvider:
    protocol_version = "2025-06-18"
    instructions = (
        "Start with zscope.projects.list for known projects or zscope.projects.overview "
        "for an absolute directory on the execution host. Use zscope.projects.open for an "
        "existing config or zscope.projects.create to create one. Reuse its project_id. "
        "For setup, call zscope.onboard.inspect and group unresolved questions. "
        "Configure multi-role LLMs with zscope.llm.configure: pass named profiles (preferring "
        "'providers' indexed by unique base_url with api_key/api_keys and per-model "
        "rate_limit_per_minute/max_concurrent_requests/context_window) plus 'llm_profiles' "
        "(modeling/analysis/validation/wiki_compiler/review_memory) and optional 'vision_llm_ref'; "
        "then probe with zscope.config.probe_llm(profile='all'). "
        "To continue previous work, call zscope.jobs.list, then zscope.scan.status using "
        "the selected job_id. Check report_available, partial and coverage before interpreting "
        "an empty findings list. Follow next_offset when has_more is true for results "
        "that must be complete. Report any prevalidation_plan or snapshot_sync_pending "
        "warnings. Never approve semantics on the user's behalf or assume blanket consent. "
        "Preview with semantics.review(preview=true), semantics.review_recommendations, "
        "or semantics.promote_recommendations. "
        "Explain scope, then use exactly one user selection via the MCP form or Web link. "
        "Never fill in the user's choices or write YAML to bypass review. "
        "Request zscope.guided_setup_and_scan for the full walkthrough."
    )

    def __init__(self, library: ProjectLibrary | None = None):
        from .assistant_reviews import ReviewInbox

        self.review_inbox = ReviewInbox()
        self._library = library
        self._lock = threading.Lock()
        self._job_adapters: dict[tuple[type[Any], Path, bool], Any] = {}

    def _jobs_adapter(self, path: Path, *, static_only: bool = False) -> Any:
        from .jobs_adapter import McpJobsAdapter

        key = (McpJobsAdapter, path, static_only)
        with self._lock:
            adapter = self._job_adapters.get(key)
            if adapter is None:
                if len(self._job_adapters) >= 32:
                    self._job_adapters.clear()
                adapter = McpJobsAdapter(path, static_only=static_only)
                self._job_adapters[key] = adapter
            return adapter

    @property
    def library(self) -> ProjectLibrary:
        with self._lock:
            if self._library is None:
                from ..web.projects import ProjectLibrary

                self._library = ProjectLibrary()
            return self._library

    def close(self) -> None:
        with self._lock:
            self._job_adapters.clear()
        if self._library is not None:
            self._library.close()

    def list_resources(self) -> list[Any]:
        return [
            {
                "uri": "zscope://config/schema",
                "name": "Z-SCOPE Config v3 JSON Schema",
                "description": "Single-source JSON Schema for Z-SCOPE public configuration v3.",
                "mimeType": "application/json",
            },
            {
                "uri": "zscope://config/reference/c_cpp",
                "name": "Z-SCOPE C/C++ Config v3 Reference",
                "description": "Commented v3 reference YAML template for C/C++ projects.",
                "mimeType": "text/yaml",
            },
            {
                "uri": "zscope://config/reference/java",
                "name": "Z-SCOPE Java Config v3 Reference",
                "description": "Commented v3 reference YAML template for Java projects.",
                "mimeType": "text/yaml",
            },
        ]

    def read_resource(self, uri: str) -> dict[str, Any]:
        from ..config.v3 import public_json_schema, reference_config_yaml

        if uri == "zscope://config/schema":
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(public_json_schema(), ensure_ascii=False, indent=2),
                    }
                ]
            }
        if uri in {"zscope://config/reference/c_cpp", "zscope://config/reference/java"}:
            language = uri.rsplit("/", 1)[-1]
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "text/yaml",
                        "text": reference_config_yaml(language),
                    }
                ]
            }
        raise ValueError(f"Unknown resource: {uri}")

    def list_prompts(self) -> list[Any]:
        return [{"name": "zscope.guided_setup_and_scan", "description": "配置并运行工程静态检查"}]

    def get_prompt(self, name: str, arguments: Any = None) -> dict[str, Any]:
        if name != "zscope.guided_setup_and_scan":
            raise ValueError("Unknown prompt")
        from importlib.resources import files

        skill = (
            files("zscope")
            .joinpath("mcp/skills/zscope-assistant/SKILL.md")
            .read_text(encoding="utf-8")
        )
        return {"messages": [{"role": "user", "content": {"type": "text", "text": skill}}]}

    def list_tools(self, version: str = "") -> list[dict[str, Any]]:
        descriptions = {
            "projects.list": "Start here for known projects. Returns saved config paths, availability and project_id on this host.",
            "projects.browse": "Find directories and .yaml/.yml files on the execution host. Use projects.overview to identify a project.",
            "projects.overview": "Inspect an absolute host directory before setup. Samples languages, build files and config names without writing or registering a project.",
            "projects.open": "Open an existing YAML or a directory containing zscope.yaml. Reuse the returned project_id for this project.",
            "projects.create": "Write a new v3 config in the selected host directory. Use projects.overview first to check language and existing files.",
            "workspace.read_files": "Read project text files, up to 128000 characters each. Check per-path exists, error and truncated fields.",
            "onboard.inspect": "First setup check after opening a project. Read readiness, missing settings, suggested questions, next_actions and checks not yet run.",
            "llm.configure": "Save named LLM profiles and role bindings in the project config with secrets isolated in .zscope/env. Prefer providers (indexed by unique base_url, each with api_key/api_keys and models with optional per-model rate_limit_per_minute/max_concurrent_requests/context_window), plus optional llm_profiles (modeling/analysis/validation/wiki_compiler/review_memory) and vision_llm_ref.",
            "config.get": "Read saved v3 settings with ${VAR} references intact. Request include_schema or include_reference for field definitions or examples.",
            "config.probe_llm": "Send a test request to every (base_url, api_key, model) route in the chosen profile (defaults to 'default'; pass profile='all' to probe every profile). Check reachability, timing and structured responses.",
            "config.apply": "Save a deep-merged patch or replace the entire config. Use config.get with include_schema=true before editing unknown fields.",
            "config.prepare": "Check saved configuration and start capability without running a build, model probe or job.",
            "entries.preview_patterns": "Check interface file patterns against the selected project and its path filters. Returns counts and example paths.",
            "jobs.list": "Find recent jobs for this project, newest first. Filter by status and use a returned job_id with scan.status or scan.result.",
            "schedules.list": "List scheduled runs and their states. Use jobs.list for past and current jobs.",
            "schedules.create": "Schedule a run. Use a time-zone-qualified stop_at only for deadline. Daily windows may cross midnight.",
            "schedules.cancel": "Cancel a schedule using its latest revision. Set stop_running=true only to stop its active run as well.",
            "build.preflight": "quick checks compiler options and real includes (respecting include_paths/exclude_paths). deep starts cached bitcode compilation/linking; poll build.diagnostics instead of re-calling level=deep (calling deep after a completed run launches a new run).",
            "build.diagnostics": "Read quick and deep checks, build log tails and per-target diagnostics.",
            "build.run_compile_db": "Run a build tool or project-internal script argv in the selected Linux project (inline interpreter flags such as python3 -c are disallowed). Set append=true to merge incremental build targets into existing compile_commands.json instead of overwriting. Poll build.diagnostics for logs and error_excerpts.",
            "build.record_links": "Record a C/C++ link target from its actual command arguments or a project CMake link.txt file.",
            "scan.plan": "Preview full, Git diff (diff_base, optional diff_head='HEAD'|'WORKTREE' and diff_paths), or maintain mode. workers estimates current concurrency, worker_caps gives limits. C/C++ fast_static_workers is rechecked against unlinked units, thresholds and resources at runtime.",
            "scan.run": "Start the planned static job using a stable request_id. Pass diff_head='WORKTREE' to scan uncommitted local changes. maintain and diff_base are mutually exclusive.",
            "scan.status": "Read progress, phase, revision, optional diagnosis and log tail. Check validation_progress.streaming_limits and prevalidation_plan for recovery warnings. If job_id is unknown, use jobs.list first.",
            "scan.events": "Read the job timeline. Pass after_seq to fetch later events without repeating earlier ones.",
            "scan.result": "Read the selected job's report availability, progress and results. Partial results are read-only.",
            "findings.list": "Page through the current or selected job report. Check report_status, report_available, partial and coverage before interpreting counts. Filter by path_prefix for one module.",
            "findings.detail": "Read evidence and review revisions. Reuse issue_id, report_id, view, build_context_id and any job_id from the list. Old IDs require the exact build.",
            "wiki.overview": "Check whether project knowledge is enabled and list imported documents and their status.",
            "wiki.enable": "Enable project knowledge and automatic maintenance in the saved configuration.",
            "wiki.import_files": "Import Linux project-relative documents and return one conversion receipt per file, including skipped scanned pages.",
            "wiki.import_markdown": "Import UTF-8 Markdown text with a plain .md or .markdown filename. Check the returned receipt.",
            "wiki.update_import": "Change an imported document's title or enabled state using its import_id from wiki.overview.",
            "wiki.remove_import": "Remove a document from project knowledge by import_id. Check wiki.overview before removing it.",
            "wiki.brief": "Read the current project brief and human pins before replacing any overrides.",
            "wiki.set_brief_overrides": "Replace the human pins and start incremental Wiki maintenance.",
            "wiki.rebuild": "Start incremental compilation of project knowledge. Poll wiki.rebuild_status for completion.",
            "wiki.rebuild_status": "Check rebuild progress, compiler_limits and errors. A chunk_planning failure gives the file, lines, estimated tokens and input budget before extraction.",
            "wiki.search": "Search cited sections and constraints (1–500 characters). Filter by doc_kind or module_hint. Check total and truncated. Repeat with the same query and filters using next_offset as offset until null (limit 1–100, default 25). Snippets are previews of up to 420 characters.",
            "review_memory.overview": "Check the project's review memory settings and extraction status.",
            "review_memory.enable": "Enable project review memory and automatic extraction in the saved configuration.",
            "review_memory.records": "List previous review records and follow-up questions. Use review_id with review_memory.clarify.",
            "review_memory.clarify": "Submit a verifiable explanation for an existing review and queue it for extraction.",
            "review_memory.overturn": "Restore a suppressed finding using its exact report, issue and build identity.",
            "review_memory.patterns": "List proposed knowledge updates and suggestion versions for human review before promotion.",
            "review_memory.promote": "After explicit human approval, promote the stored suggestion. C/C++ primitives enter human review as pending.",
            "findings.feedback": "Save 1–50 human decisions. confirmed and false_positive map to validated and rejected. Check snapshot_sync_pending even on success. Refresh and review conflicts before retrying.",
            "findings.disposition": "Save a disposition using revision and context_revision from the detail disposition.",
            "findings.business_review": "Answer business questions with id, answer, source_note and expected_revision from detail.",
            "scan.cancel": "Request cancellation of a queued or running job using its current revision and a stable request_id.",
            "scan.resume": "Resume an interrupted job with the current revision from scan.status. Reuse request_id only to retry the same request.",
            "semantics.status": "Check C/C++ project declaration readiness, document version and review progress.",
            "semantics.initialize": "Create an empty C/C++ project declaration file if missing. Existing declarations are preserved.",
            "semantics.search_symbols": "Find symbols in the current C/C++ inventory by name and page. Use returned IDs for declarations.",
            "semantics.entries": "Use state=catalog for featured APIs, interfaces for the full 10-category directory and relation_reviews (with per-relation support & missing_capabilities), resources for verified groups, recommended for pairs and pair_reviews, optional for clues or todo for outstanding decisions. Filter by category, kind, q and page. Directory registration alone is catalog-only; eligible relations can be promoted via promote_recommendations.",
            "semantics.entry_detail": "Read one declaration's evidence and current revision before submitting a human decision.",
            "semantics.run_task": "Start inventory or discovery, bound to the current document version.",
            "semantics.task_status": "Poll an inventory or discovery task by id. Use cursor to continue reading its progress.",
            "semantics.declare_none": "Record that no project primitives are known before discovery. This does not skip discovery.",
            "semantics.declare_primitive": "Record a known C/C++ interface using the current inventory symbol and document versions.",
            "semantics.declare_primitives": "Declare 1–100 distinct pending interfaces from one current inventory in a single atomic save. Pass shared versions once. An invalid item rejects the whole batch.",
            "semantics.skip": "Only after the user explicitly declines discovery. Pass reason=user_declined_discovery.",
            "semantics.review": "Preview manual decisions with preview=true. Explain review_conditions including auto_promoted (unknown becomes unconditional). Never accept all by default. Only the user selects what to save in the returned confirmation.",
            "semantics.review_recommendations": "Preview selected pair_reviews or relation_reviews. Relations accept key, row_version, decision, optional note, condition and custom_label for custom categories only. Explain scope. Never select on behalf of the user. After user confirmation, read the receipt without resubmission.",
            "semantics.promote_recommendations": "Preview promoting eligible advisory pairs (pair_reviews) or 10-category directory relations (relation_reviews with api:<id> key and support.can_promote=true) into formal executable contracts in zscope.semantics.yaml, or demoting already-promoted items. Explain support level, missing limitations and compiled roles. Never promote without user selection via confirm_review.",
            "semantics.confirm_review": "For confirmation.mode=form, open the client's selection form once. For web, give the user confirmation.web_path on this server and check the receipt here. Never operate the form, link or other write tools on their behalf. saved=true is final.",
            "semantics.complete": "Finish a reviewed C/C++ declaration set using the current document and evidence versions.",
        }
        return [
            {
                "name": "zscope." + name,
                "description": descriptions[name],
                "inputSchema": _schema(name),
            }
            for name in ARGUMENTS
        ]

    def call_tool(self, name: str, arguments: Any = None) -> dict[str, Any]:
        name = name.removeprefix("zscope.")
        if name not in ARGUMENTS:
            raise ValueError("Unknown assistant tool")
        if arguments is not None and not isinstance(arguments, dict):
            raise ValueError("Tool arguments must be a JSON object")
        args = dict(arguments or {})
        schema = _schema(name)
        missing = sorted(set(schema["required"]) - args.keys())
        unknown = sorted(set(args) - schema["properties"].keys())
        if missing or unknown:
            parts = []
            if missing:
                parts.append("missing required: " + ", ".join(missing))
            if unknown:
                parts.append("unexpected: " + ", ".join(unknown))
            raise ValueError(
                f"Invalid arguments for {name} ({'; '.join(parts)}). "
                f"Allowed: {', '.join(schema['properties'])}"
            )
        types: dict[str, type | tuple[type, ...]] = {
            "string": str,
            "array": list,
            "object": dict,
            "integer": int,
            "boolean": bool,
            "number": (float, int),
        }
        for key, value in args.items():
            rule = schema["properties"][key]
            if "oneOf" in rule:
                if not isinstance(value, (str, dict)) or (
                    isinstance(value, dict) and not all(isinstance(v, str) for v in value.values())
                ):
                    raise ValueError(f"{key} must contain env text or string assignments")
                continue
            kind = rule["type"]
            if not isinstance(value, types[kind]) or (
                kind in {"integer", "number"} and isinstance(value, bool)
            ):
                raise ValueError(f"{key} must be a JSON {kind}")
            if kind == "array" and not all(
                isinstance(item, types[rule["items"]["type"]]) for item in value
            ):
                raise ValueError(f"Invalid item type in {key}")
        if name == "projects.list":
            return self.library.list()
        if name == "projects.browse":
            return self.library.browse(args.get("path", ""))
        if name == "projects.overview":
            from .assistant_onboarding import project_overview

            return project_overview(args["path"])
        if name == "projects.open":
            try:
                return self.library.open(args["path"])
            except FileNotFoundError as exc:
                raise ValueError(
                    "未找到指定路径或 zscope.yaml。用 zscope.projects.overview 查看工程目录，"
                    "再用 zscope.projects.open 打开已有配置或用 zscope.projects.create 新建。"
                ) from exc
        if name == "projects.create":
            return self.library.create(args)
        if name.startswith(("wiki.", "review_memory.")):
            from .assistant_knowledge import knowledge_tool

            return knowledge_tool(self.library, name, args)
        if name.startswith("findings."):
            from .assistant_findings import findings_tool

            return findings_tool(self.library.context(args.pop("project_id")), name, args)
        project_id = args.pop("project_id")
        path = self.library.resolve_path(project_id)
        root = path.parent
        if name == "jobs.list":
            from .assistant_jobs import list_jobs

            return list_jobs(path, args, adapter=self._jobs_adapter(path, static_only=False))
        if name.startswith("semantics."):
            action = name.split(".")[1]
            from ..web.semantics_service import SemanticsService

            service = SemanticsService(path)
            if action in {"review", "review_recommendations", "promote_recommendations"}:
                if action == "review" and args.get("preview") is not True:
                    return {
                        "success": False, "saved": False, "code": "human_confirmation_required",
                        "error": "请先用 preview=true 预检，由用户在表单或网页中选择。禁止代替用户提交。",
                    }
                endpoint = "/api/semantics/" + {
                    "review": "review",
                    "review_recommendations": "recommendations",
                    "promote_recommendations": "recommendations/promote",
                }[action]
                return self.review_inbox.prepare(service, project_id, endpoint, args)
            if action == "confirm_review":
                try:
                    result = self.review_inbox.request(service, args["review_id"])
                except ValueError as exc:
                    return {"success": False, "code": "review_unavailable", "error": str(exc)}
                return {**result, "success": result["state"] != "failed"}
            if action in SEMANTICS_GET:
                status, data = service.get(
                    "/api/semantics" + SEMANTICS_GET[action], urlencode(args)
                )
            else:
                if action == "declare_none":
                    args["declaration"] = "none_known"
                status, data = service.post("/api/semantics" + SEMANTICS_POST[action], args)
            return {**data, "success": status < 400}
        build = None
        if name.startswith("build.") or name in {"schedules.create", "scan.run", "scan.resume"}:
            from ..orchestration.build_preflight import BuildPreflightService

            build = BuildPreflightService(path)
        if build is not None:
            if name == "build.preflight":
                if args["level"] == "quick":
                    return build.quick()
                if args["level"] == "deep":
                    return build.launch("deep", scan_depth=args.get("scan_depth"))
                raise ValueError("level must be quick or deep")
            if name == "build.diagnostics":
                return build.diagnostics(args.get("scan_depth"))
            if name == "build.run_compile_db":
                if not args["command"] or not isinstance(args["command"], list):
                    raise ValueError("Provide a build command as an argv array")
                return build.launch("compile_db", **args)
            if name == "build.record_links":
                from ..cli.link_record import record_command
                from ..config.config import ConfigLoader

                db = ConfigLoader.load(str(path), read_only=True).project.compile_commands_path
                if db is None:
                    raise ValueError("Select a C/C++ compilation database")
                data = record_command(
                    root,
                    db,
                    args.get("command", []),
                    _inside(root, args.get("directory", ".")),
                    _inside(root, args["cmake_link_file"]) if args.get("cmake_link_file") else None,
                )
                return {"output": data["output"], "target_id": data["target_id"]}
            quick = build.quick()
            if quick["state"] != "ready":
                return {"success": False, "preflight": quick}
        if name.startswith("schedules."):
            from ..orchestration.jobs.schedules import ScanScheduleService

            response = getattr(
                ScanScheduleService(path, assistant_preflight=True), name.split(".")[1]
            )(**args)
            result = {**response.payload, "success": response.status_code < 400}
            if result["success"] and build is not None:
                result["preflight"] = result["schedule"].get("preflight", quick)
            return result
        if name == "scan.plan":
            from dataclasses import asdict
            from ..config.config import ConfigLoader
            from ..orchestration.adaptive_spec import AdaptiveSpecPlanner
            from ..orchestration.jobs.prevalidation_plan import prevalidation_plan_limits

            from ..orchestration.jobs.models import JobError
            from ..orchestration.jobs.runner import scan_options

            config = ConfigLoader.load(str(path), read_only=True, scan_depth=args.get("scan_depth"))
            try:
                options = scan_options(root, **{k: v for k, v in args.items() if k != "scan_depth"})
            except JobError as exc:
                raise ValueError(str(exc)) from exc
            return {
                **asdict(AdaptiveSpecPlanner().plan(config)),
                "prevalidation_plan_limits": (
                    prevalidation_plan_limits() if config.project.language == "c_cpp" else None
                ),
                **options,
                "static_only": True,
                "scan_mode": (
                    "diff"
                    if options.get("diff_base")
                    else "maintain" if options.get("maintain") else "full"
                ),
            }
        if name.startswith("scan."):
            action = name.split(".")[1]
            log_tail_bytes = 4096
            if action == "status":
                log_tail_bytes = args.pop("log_tail_bytes", 4096)
                if not 0 <= log_tail_bytes <= 32768:
                    raise ValueError("log_tail_bytes must be between 0 and 32768")
            result = dict(
                getattr(
                    self._jobs_adapter(path, static_only=action == "run"),
                    "start" if action == "run" else action,
                )(args)
            )
            if action == "status" and result.get("success"):
                job_data = (result.get("data") or {}).get("job")
                if isinstance(job_data, dict):
                    result["validation_progress"] = job_data.get("validation_progress")
                    if job_data.get("prevalidation_plan"):
                        result["prevalidation_plan"] = job_data["prevalidation_plan"]
                    tail = _read_job_log_tail(root, job_data, log_tail_bytes)
                    if tail is not None:
                        result["log_tail"], result["log_size_bytes"] = tail
                    from .assistant_jobs import add_job_diagnosis

                    add_job_diagnosis(result)
            if result.get("success") and build is not None:
                result["preflight"] = quick
            return result
        if name == "workspace.read_files":
            resolved_root = root.resolve()
            files = []
            for raw in args["paths"]:
                target = _resolve_inside(resolved_root, raw)
                rel = str(target.relative_to(resolved_root))
                if not target.exists():
                    files.append(
                        {
                            "path": rel,
                            "exists": False,
                            "text": None,
                            "truncated": False,
                            "error": "File not found",
                        }
                    )
                    continue
                if target.is_dir():
                    files.append(
                        {
                            "path": rel,
                            "exists": True,
                            "is_dir": True,
                            "text": None,
                            "truncated": False,
                            "error": "Path is a directory",
                        }
                    )
                    continue
                try:
                    with target.open(encoding="utf-8", errors="replace") as stream:
                        content = stream.read(128001)
                except OSError as exc:
                    files.append(
                        {
                            "path": rel,
                            "exists": target.exists(),
                            "text": None,
                            "truncated": False,
                            "error": str(exc),
                        }
                    )
                    continue
                files.append(
                    {
                        "path": rel,
                        "exists": True,
                        "text": content[:128000],
                        "truncated": len(content) > 128000,
                    }
                )
            return {"files": files}
        if name == "entries.preview_patterns":
            from ..common.utils import matches_interface_path

            scope = _inside(root, args.get("search_root", "."))
            from ..config.project_env import project_environment
            from ..config.support import _expand_env, _interface_patterns, load_yaml_unique

            patterns = _interface_patterns(args["patterns"], "patterns")
            project = load_yaml_unique(path)["project"]
            environment = project_environment(path)
            includes, excludes = (
                [
                    (root / p).resolve()
                    for p in _expand_env(project.get(field, []), environment=environment)
                ]
                for field in ("include_paths", "exclude_paths")
            )
            results: list[dict[str, Any]] = [
                {"pattern": pat, "count": 0, "samples": []} for pat in patterns
            ]

            def allowed(target: Path, *, directory: bool = False) -> bool:
                target = target.resolve()
                if (
                    not target.is_relative_to(root)
                    or any(
                        part == ".git" or part.startswith((".zscope_", ".zscope-"))
                        for part in target.relative_to(root).parts
                    )
                    or any(target.is_relative_to(p) for p in excludes)
                ):
                    return False
                return not includes or any(
                    target.is_relative_to(p) or (directory and p.is_relative_to(target))
                    for p in includes
                )

            for directory, dirs, names in os.walk(scope):
                dirs[:] = [d for d in dirs if allowed(Path(directory) / d, directory=True)]
                for filename in names:
                    target = Path(directory) / filename
                    if not allowed(target):
                        continue
                    for result in results:
                        if matches_interface_path(str(target), [result["pattern"]], scope):
                            result["count"] += 1
                            if len(result["samples"]) < 10:
                                result["samples"].append(target.relative_to(root).as_posix())
            return {"patterns": results}
        if name == "llm.configure":
            from ..config.project_env import configure

            if not any(
                key in args for key in ("profiles", "env", "llm_profiles", "vision_llm_ref")
            ):
                raise ValueError(
                    "Pass profiles, llm_profiles, vision_llm_ref, and/or env to configure project LLMs"
                )
            return configure(
                path,
                args.get("profiles"),
                args.get("env"),
                llm_profiles=args.get("llm_profiles"),
                vision_llm_ref=args.get("vision_llm_ref"),
                set_vision_llm_ref="vision_llm_ref" in args,
            )
        if name == "config.get":
            from ..config.editor import read_structured_document
            from ..config.v3 import public_json_schema, reference_config_yaml

            try:
                structured = read_structured_document(path)
                parse_error = None
            except (ValueError, OSError) as exc:
                structured = {"config": {}, "config_version": None, "language": None}
                parse_error = str(exc)
            language = structured.get("language") or "c_cpp"
            payload: dict[str, Any] = {
                "config_file": path.name,
                "config_version": structured.get("config_version"),
                "language": structured.get("language"),
                "config": structured["config"],
            }
            if parse_error is not None:
                payload["parse_error"] = parse_error
            if args.get("include_schema", False):
                payload["schema"] = public_json_schema()
            if args.get("include_reference", False):
                payload["reference_yaml"] = reference_config_yaml(
                    language if language in {"c_cpp", "java"} else "c_cpp"
                )
            return payload
        if name == "config.probe_llm":
            return _probe(path, **args)
        if name == "config.apply":
            from ..config.editor import patch_document_data, save_document_data

            has_config = "config" in args
            has_patch = "patch" in args
            if has_config == has_patch:
                raise ValueError(
                    "Pass either patch (incremental deep-merge) or config (full v3 document), not both"
                )
            try:
                if has_patch:
                    patch_document_data(path, args["patch"], expand_environment=False)
                else:
                    save_document_data(path, args["config"], expand_environment=False)
            except ValueError as exc:
                return {
                    "success": False,
                    "error": str(exc),
                    "hint": (
                        "Call zscope.config.get with include_schema=true to check v3 fields. "
                        "For examples set include_reference=true. Prefer patch for incremental edits."
                    ),
                    "readiness": {
                        "missing_required": [str(exc)],
                        "ambiguous_choices": [],
                        "suggested_questions": [str(exc)],
                        "next_actions": ["zscope.config.get", "zscope.config.apply"],
                    },
                }
        from .assistant_onboarding import inspect_project

        return inspect_project(path)
