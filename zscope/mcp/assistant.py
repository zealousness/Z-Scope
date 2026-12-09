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
    "projects.open": "path",
    "projects.create": "directory language ?filename ?target_id ?compile_commands ?preset",
    "workspace.read_files": "paths",
    "onboard.inspect": "",
    "llm.configure": "?profiles ?env",
    "config.get": "?include_schema ?include_reference",
    "config.probe_llm": "?profile ?timeout_seconds",
    "config.apply": "?config ?patch",
    "config.prepare": "",
    "entries.preview_patterns": "patterns ?search_root",
    "schedules.list": "",
    "schedules.create": "request_id scan_depth end_mode ?start_at ?stop_at ?daily_window ?maintain",
    "schedules.cancel": "schedule_id base_revision request_id ?stop_running",
    "build.preflight": "level ?scan_depth",
    "build.diagnostics": "?scan_depth",
    "build.run_compile_db": "command ?directory",
    "build.record_links": "?command ?cmake_link_file ?directory",
    "scan.plan": "?scan_depth ?diff_base ?diff_head ?diff_paths ?maintain",
    "scan.run": "request_id ?scan_depth ?stop_at ?diff_base ?diff_head ?diff_paths ?maintain",
    "scan.status": "job_id ?log_tail_bytes",
    "scan.events": "job_id ?after_seq",
    "scan.result": "job_id",
    "findings.list": "?job_id ?view ?path_prefix ?function ?severity ?acceptance ?validation_status ?category ?query ?page ?limit",
    "findings.detail": "issue_id ?report_id ?job_id",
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
    "wiki.search": "query ?doc_kind ?module_hint",
    "review_memory.overview": "",
    "review_memory.enable": "",
    "review_memory.records": "?status",
    "review_memory.clarify": "review_id rebuttal",
    "review_memory.overturn": "report_id issue_id build_context_id ?reason",
    "review_memory.patterns": "",
    "review_memory.promote": "pattern_id target ?destination ?suggestion_version",
    "findings.feedback": "items",
    "findings.disposition": "report_id issue_id action base_revision base_context_revision ?reason ?expires_at ?duplicate_of",
    "findings.business_review": "report_id issue_id context_revision answers",
    "scan.cancel": "job_id base_revision request_id",
    "scan.resume": "job_id base_revision request_id",
    "semantics.status": "",
    "semantics.initialize": "",
    "semantics.search_symbols": "?q ?page",
    "semantics.entries": "?state ?q ?page",
    "semantics.entry_detail": "collection id",
    "semantics.run_task": "mode version request_id",
    "semantics.task_status": "id ?cursor",
    "semantics.declare_none": "version ?evidence_version",
    "semantics.declare_primitive": "version inventory_version symbol_id role ?evidence_version ?carrier ?argument ?members ?dereference ?condition ?resource_family ?pairs",
    "semantics.skip": "reason ?version",
    "semantics.review": "items version evidence_version",
    "semantics.complete": "version evidence_version",
}
TYPES = {
    "command": "array",
    "config": "object",
    "patch": "object",
    "profiles": "object",
    "include_schema": "boolean",
    "include_reference": "boolean",
    "items": "array",
    "answers": "array",
    "limit": "integer",
    "patterns": "array",
    "diff_paths": "array",
    "maintain": "boolean",
    "paths": "array",
    "scope_paths": "array",
    "human_overrides": "array",
    "enabled": "boolean",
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
    "declare_none": "/declare",
    "skip": "/skip",
    "run_task": "/tasks",
    "review": "/review",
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
    if "diff_head" in props:
        props["diff_head"]["description"] = (
            "Target Git ref (default 'HEAD'). Pass 'WORKTREE' to compare diff_base against "
            "uncommitted working-tree changes (staged, unstaged, and untracked source files)."
        )
    if name == "projects.create":
        props["language"]["enum"] = ["c_cpp", "java"]
        props["preset"]["enum"] = ["fast", "balanced", "deep"]
    elif name == "build.preflight":
        props["level"]["enum"] = ["quick", "deep"]
    elif name == "schedules.create":
        props["end_mode"]["enum"] = ["complete", "deadline"]
    elif name == "semantics.run_task":
        props["mode"]["enum"] = ["inventory", "discovery"]
    elif name == "semantics.skip":
        props["reason"].update(
            enum=["user_declined_discovery"],
            description="Pass 'user_declined_discovery' only after the user explicitly declines primitive discovery.",
        )
    elif name == "llm.configure":
        props["profiles"]["description"] = (
            "Map of profile name (e.g. 'default') to {base_urls, models, api_key, ...}. "
            "Credentials are stored in ~/.zscope/envs/<project_id>.env and referenced as ${VAR} in zscope.yaml."
        )
        props["env"]["description"] = (
            "Optional .env text or {VAR: value} map saved to ~/.zscope/envs/<project_id>.env."
        )
    if name == "wiki.import_files":
        props["paths"]["minItems"] = 1
    if name == "findings.list":
        props["view"].update(enum=["with_needs_review", "default", "suppressed"], default="with_needs_review")
        props["page"].update(minimum=1, default=1)
        props["limit"].update(minimum=1, maximum=100, default=20)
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
            default=True,
            description="Include the single-source public config v3 JSON Schema (default true).",
        )
        props["include_reference"].update(
            default=True,
            description="Include a commented v3 reference YAML for this project's language (default true).",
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


def _read_job_log_tail(
    root: Path, job: dict[str, Any], max_bytes: int
) -> tuple[str, int] | None:
    if max_bytes <= 0:
        return None
    jobs_root = (root / ".zscope_jobs").resolve()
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


def _inspect(path: Path) -> dict[str, Any]:
    from ..config.v3_preparation import prepare_saved_config

    missing, choices, questions, actions = [], [], [], []
    try:
        prepared = prepare_saved_config(str(path))
        for reason in prepared["version3"]["start_capability"]["reasons"]:
            code = reason["code"]
            if code == "multi_target_execution_unwired":
                choices.append(code)
                questions.append("本次要扫描哪个构建目标？")
            elif code not in missing:
                missing.append(code)
                questions.append(reason["message"])
            actions.append(
                "zscope.semantics.status"
                if "semantics" in code
                else "zscope.build.preflight" if "compile" in code else "zscope.config.apply"
            )
    except (ValueError, OSError) as exc:
        message = str(exc)
        missing.append(message)
        if "unset environment variable" in message:
            from ..config.editor import _available_environment
            from ..config.project_env import project_environment
            from ..config.support import load_yaml_unique

            _, unresolved = _available_environment(
                load_yaml_unique(path), project_environment(path)
            )
            missing = sorted({name for names in unresolved.values() for name in names})
            actions.append("zscope.llm.configure")
        else:
            actions.append("zscope.config.apply")
        questions.append(message)
        prepared = {}
    from ..config.editor import read_structured_document
    from ..retrieval.indexing_runtime import resource_limits

    try:
        current_config = read_structured_document(path)["config"]
    except (ValueError, OSError):
        current_config = {}
    return {
        "config": current_config,
        "preparation": prepared,
        "resources": resource_limits(),
        "readiness": {
            "missing_required": missing,
            "ambiguous_choices": choices,
            "suggested_questions": questions,
            "next_actions": list(dict.fromkeys(actions)),
        },
    }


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

    config_digest = file_digest(path)
    llm = ConfigLoader.load(str(path), read_only=True).llms[profile]

    def probe(pair: tuple[str, str]) -> dict[str, Any]:
        url, model = pair
        started = time.monotonic()
        endpoint = url.rstrip("/")
        if not endpoint.endswith("/chat/completions"):
            endpoint += "/chat/completions"
        row: dict[str, Any] = {
            "endpoint": url,
            "profile": profile,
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
                            headers={"Authorization": "Bearer " + llm.api_key},
                            json=data,
                        ) as response:
                            row["status"] = response.status_code
                            if response.status_code != 200:
                                async for part in response.aiter_bytes(chunk_size=1200):
                                    detail = part.decode("utf-8", errors="replace")
                                    row["error_detail"] = detail.replace(llm.api_key, "[redacted]")[
                                        :300
                                    ]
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

    pairs = [(url, model) for url in llm.base_urls for model in llm.models]
    from ..retrieval.indexing_runtime import local_workers

    with ThreadPoolExecutor(max_workers=local_workers(4, len(pairs), 16)) as pool:
        measured = list(pool.map(probe, pairs))
    from ..config.project_env import project_id
    from ..retrieval.compile_commands_prepare import _lock
    from ..retrieval.indexing_identity import atomic_json

    directory = path.parent / ".zscope_jobs" / "preflight" / project_id(path)
    with _lock(directory):
        marker = directory / "llm_probe.json"
        if file_digest(path) != config_digest:
            raise ValueError("Configuration changed during model probe")
        prior = json.loads(marker.read_bytes()) if marker.is_file() else {}
        previous = prior.get("probes", []) if prior.get("config_digest") == config_digest else []
        combined = [row for row in previous if row.get("profile", "default") != profile]
        atomic_json(marker, {"config_digest": config_digest, "probes": combined + measured})
    return {"probes": measured}


class AssistantProvider:
    protocol_version = "2025-06-18"

    def __init__(self, library: ProjectLibrary | None = None):
        self._library = library
        self._lock = threading.Lock()

    @property
    def library(self) -> ProjectLibrary:
        with self._lock:
            if self._library is None:
                from ..web.projects import ProjectLibrary

                self._library = ProjectLibrary()
            return self._library

    def close(self) -> None:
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
            "scan.plan": "Preview full, Git diff (diff_base, optional diff_head='HEAD'|'WORKTREE' and diff_paths), or maintain mode.",
            "scan.run": "Start the planned static job using a stable request_id. Pass diff_head='WORKTREE' to scan uncommitted local changes. maintain and diff_base are mutually exclusive.",
            "scan.status": "Check durable job status, live indexing/analysis phase and progress counts, and the latest scanner.log tail (log_tail).",
            "findings.list": "Page through a project or bound job report. path_prefix selects a module directory.",
            "findings.detail": "Read the finding's Markdown evidence, source excerpts, human review and writeback revisions.",
            "findings.feedback": "Save human decisions and explanations. confirmed and false_positive map to validated and rejected.",
            "findings.disposition": "Save a disposition using revision and context_revision from the detail disposition.",
            "findings.business_review": "Answer business questions with id, answer, source_note and expected_revision from detail.",
            "wiki.import_files": "Import Linux project-relative documents and return one conversion receipt per file, including skipped scanned pages.",
            "wiki.import_markdown": "Import UTF-8 Markdown text with a plain .md or .markdown filename. Check the returned receipt.",
            "wiki.set_brief_overrides": "Replace the human pins and start incremental Wiki maintenance.",
            "wiki.search": "Search cited sections and constraints. Optional filters are doc_kind and module_hint.",
            "review_memory.clarify": "Submit a verifiable explanation for an existing review and queue it for extraction.",
            "review_memory.overturn": "Restore a suppressed finding using its exact report, issue and build identity.",
            "review_memory.promote": "After explicit human approval, promote the stored suggestion. C/C++ primitives enter human review as pending.",
            "llm.configure": "Save named LLM profiles in the Linux user environment. Pass profiles mapping names to base_urls, models and api_key, or paste env text for the configured variables.",
            "config.get": "Read the saved v3 configuration (preserving ${VAR} references), single-source v3 JSON Schema, and commented reference YAML for this project.",
            "config.apply": "Validate and atomically update zscope.yaml. Prefer patch (deep-merged onto the saved v3 document, preserving llms/wiki/review_memory/targets) or pass config for full v3 document replacement. Call zscope.config.get first to check exact v3 field names.",
            "build.preflight": "quick checks compiler options and real includes. deep starts cached bitcode compilation/linking.",
            "build.run_compile_db": "Run the supplied build argv in the selected Linux project. Poll build.diagnostics for logs.",
            "build.diagnostics": "Read quick and deep checks, build log tails and per-target diagnostics.",
            "semantics.skip": "Only after the user explicitly declines discovery. Pass reason=user_declined_discovery.",
            "semantics.run_task": "Start inventory or discovery, bound to the current document version.",
            "semantics.review": "Review selected items with collection, id, row_version, decision and reason.",
            "schedules.create": "Use absolute timestamps and end_mode=complete or deadline. A daily_window may cross midnight.",
        }
        return [
            {
                "name": "zscope." + name,
                "description": descriptions.get(name, name.replace(".", " ").replace("_", " ")),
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
        if name == "projects.open":
            return self.library.open(args["path"])
        if name == "projects.create":
            return self.library.create(args)
        if name.startswith(("wiki.", "review_memory.")):
            from .assistant_knowledge import knowledge_tool

            return knowledge_tool(self.library, name, args)
        if name.startswith("findings."):
            from .assistant_findings import findings_tool

            return findings_tool(self.library.context(args.pop("project_id")), name, args)
        path = self.library.resolve_path(args.pop("project_id"))
        root = path.parent
        if name.startswith("semantics."):
            action = name.split(".")[1]
            from ..web.semantics_service import SemanticsService

            service = SemanticsService(path)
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

            from ..orchestration.jobs.models import JobError
            from ..orchestration.jobs.runner import scan_options

            config = ConfigLoader.load(str(path), read_only=True, scan_depth=args.get("scan_depth"))
            try:
                options = scan_options(root, **{k: v for k, v in args.items() if k != "scan_depth"})
            except JobError as exc:
                raise ValueError(str(exc)) from exc
            return {
                **asdict(AdaptiveSpecPlanner().plan(config)),
                **options,
                "static_only": True,
                "scan_mode": (
                    "diff"
                    if options.get("diff_base")
                    else "maintain" if options.get("maintain") else "full"
                ),
            }
        if name.startswith("scan."):
            from .jobs_adapter import McpJobsAdapter

            action = name.split(".")[1]
            log_tail_bytes = 4096
            if action == "status":
                log_tail_bytes = args.pop("log_tail_bytes", 4096)
                if not 0 <= log_tail_bytes <= 32768:
                    raise ValueError("log_tail_bytes must be between 0 and 32768")
            result = dict(
                getattr(
                    McpJobsAdapter(path, static_only=True), "start" if action == "run" else action
                )(args)
            )
            if action == "status" and result.get("success"):
                job_data = (result.get("data") or {}).get("job")
                if isinstance(job_data, dict):
                    tail = _read_job_log_tail(root, job_data, log_tail_bytes)
                    if tail is not None:
                        result["log_tail"], result["log_size_bytes"] = tail
            if result.get("success") and build is not None:
                result["preflight"] = quick
            return result
        if name == "workspace.read_files":
            files = []
            for raw in args["paths"]:
                target = _inside(root, raw)
                with target.open(encoding="utf-8", errors="replace") as stream:
                    content = stream.read(128001)
                files.append(
                    {
                        "path": str(target.relative_to(root)),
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

            if "profiles" not in args and "env" not in args:
                raise ValueError("Pass profiles and/or env to configure project LLMs")
            return configure(path, args.get("profiles"), args.get("env"))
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
            if args.get("include_schema", True):
                payload["schema"] = public_json_schema()
            if args.get("include_reference", True):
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
                        "Call zscope.config.get to inspect the current config, v3 JSON Schema, "
                        "and commented reference YAML. Prefer patch for incremental edits."
                    ),
                    "readiness": {
                        "missing_required": [str(exc)],
                        "ambiguous_choices": [],
                        "suggested_questions": [str(exc)],
                        "next_actions": ["zscope.config.get", "zscope.config.apply"],
                    },
                }
        return _inspect(path)
