"""Read-only project discovery and readiness for the multi-project assistant."""

from __future__ import annotations

import os
from collections import deque
from pathlib import Path
from typing import Any

from ..config.editor import _available_environment
from ..config.project_env import project_environment
from ..config.support import load_yaml_unique
from ..config.v3 import parse_user_config_v3_document
from ..config.v3_preparation import MULTI_TARGET_REASON, prepare_parsed_config
from ..retrieval.indexing_runtime import resource_limits

_MAX_ENTRIES = 2048
_MAX_DEPTH = 10
_MAX_FILES = 20
_SKIP_DIRS = {"node_modules", "__pycache__", "CMakeFiles"}
_SOURCE_SUFFIXES = {
    "c_cpp": {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"},
    "java": {".java"},
}
_BUILD_MARKERS = {
    "c_cpp": {"CMakeLists.txt", "meson.build", "compile_commands.json"},
    "java": {
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
    },
}
_OTHER_BUILD_FILES = {"Makefile", "makefile", "GNUmakefile", "build.ninja", "BUILD.bazel"}


def project_overview(path: str) -> dict[str, Any]:
    """Sample names only. Do not follow child links, open files or register projects."""
    root = Path(path).expanduser()
    if not root.is_absolute():
        raise ValueError("请输入执行机器上的绝对路径")
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("请选择目录，已有 YAML 可直接通过路径打开")

    sources: dict[str, list[str]] = {key: [] for key in _SOURCE_SUFFIXES}
    builds: list[str] = []
    databases: list[str] = []
    configs: list[str] = []
    languages: set[str] = set()
    queue = deque([(root, 0)])
    examined = 0
    truncated = False
    while queue and examined < _MAX_ENTRIES:
        directory, depth = queue.popleft()
        try:
            # scandir streams even very large directories. Path.iterdir/os.walk may
            # materialize every child before yielding the first item.
            with os.scandir(directory) as entries:
                for entry in entries:
                    if examined >= _MAX_ENTRIES:
                        truncated = True
                        break
                    examined += 1
                    name = entry.name
                    if entry.is_dir(follow_symlinks=False):
                        if name.startswith(".") or name in _SKIP_DIRS:
                            continue
                        if depth < _MAX_DEPTH:
                            queue.append((Path(entry.path), depth + 1))
                        else:
                            truncated = True
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    relative = Path(entry.path).relative_to(root).as_posix()
                    suffix = Path(name).suffix.lower()
                    if not depth and suffix in {".yaml", ".yml"}:
                        configs.append(name)
                    if name == "compile_commands.json":
                        databases.append(relative)
                    if name in _OTHER_BUILD_FILES:
                        builds.append(relative)
                    for language, markers in _BUILD_MARKERS.items():
                        if name in markers:
                            builds.append(relative)
                            languages.add(language)
                        if suffix in _SOURCE_SUFFIXES[language]:
                            sources[language].append(relative)
                            languages.add(language)
        except OSError:
            if not depth:
                raise
            truncated = True

    suggested = next(iter(languages)) if len(languages) == 1 else None
    questions = []
    if not suggested and "zscope.yaml" not in configs:
        questions.append("本次工程要分析 C/C++ 还是 Java？")
    if len(databases) > 1:
        questions.append("要使用哪一份编译数据库？")
    actions = []
    if any(name != "zscope.semantics.yaml" for name in configs):
        actions.append("zscope.projects.open")
        if "zscope.yaml" not in configs:
            questions.append("根目录里的 YAML 文件中有现成的 Z-SCOPE 配置吗？")
    if "zscope.yaml" not in configs and not (
        suggested == "c_cpp" and "zscope.semantics.yaml" in configs
    ):
        actions.append("zscope.projects.create")
    if not actions or (suggested is None and "zscope.yaml" not in configs):
        actions.append("zscope.projects.browse")
    configs.sort(key=lambda name: (name != "zscope.yaml", not name.startswith("zscope."), name))
    return {
        "path": str(root),
        "languages": sorted(languages),
        "suggested_language": suggested,
        "source_samples": {key: sorted(files)[:5] for key, files in sources.items()},
        "build_files": sorted(builds)[:_MAX_FILES],
        "compile_commands": sorted(databases)[:_MAX_FILES],
        "yaml_files": configs[:_MAX_FILES],
        "names_only": True,
        "entries_examined": examined,
        "truncated": truncated
        or bool(queue)
        or any(len(files) > _MAX_FILES for files in (builds, databases, configs)),
        "suggested_questions": questions,
        "next_actions": actions,
    }


def _prepare(
    path: Path, document: dict[str, Any], unresolved: dict[str, list[str]]
) -> dict[str, Any]:
    # The editor retains missing references. Only unresolved model settings
    # can be projected safely: never interpret an unexpanded path as a file.
    prepared = prepare_parsed_config(parse_user_config_v3_document(path, document))
    if unresolved:
        for profile in prepared["models"]:
            if any(field.startswith(f"llms.{profile['profile']}.") for field in unresolved):
                profile["configured"] = False
        capability = prepared["version3"]["start_capability"]
        capability["startable"] = False
        capability["reasons"].append(
            {"code": "environment_unresolved", "message": "模型配置引用了未设置的环境变量。"}
        )
    return prepared


def inspect_project(path: Path) -> dict[str, Any]:
    """Keep the four readiness fields stable while exposing check coverage."""
    config: dict[str, Any] = {}
    prepared: dict[str, Any] = {}
    unresolved: dict[str, list[str]] = {}
    missing: list[str] = []
    choices: list[str] = []
    questions: list[str] = []
    decisions: list[str] = []
    actions: list[str] = []
    warnings: list[dict[str, str]] = []
    not_run = ["zscope.config.probe_llm", "zscope.entries.preview_patterns"]
    try:
        config = load_yaml_unique(path)
        available, unresolved = _available_environment(config, project_environment(path))
        if unresolved:
            missing = sorted({name for names in unresolved.values() for name in names})
            questions.append("待设置的环境变量包括 " + "、".join(missing) + "。")
            if any(field.startswith("llms.") for field in unresolved):
                actions.append("zscope.llm.configure")
        if any(not field.startswith("llms.") for field in unresolved):
            questions.append("工程配置中还有未展开的变量，补齐后请重新检查路径与工具。")
            actions.extend(["zscope.config.apply", "zscope.onboard.inspect"])
        else:
            prepared = _prepare(path, available, unresolved)
    except (ValueError, OSError) as exc:
        missing.append(str(exc))
        questions.append(str(exc))
        actions.extend(["zscope.config.get", "zscope.config.apply"])

    if prepared:
        v3 = prepared["version3"]
        if prepared["project"]["language"] == "c_cpp":
            not_run.append("zscope.build.preflight")
        for reason in v3["start_capability"]["reasons"]:
            code = reason["code"]
            if code == "environment_unresolved":
                continue
            if code == MULTI_TARGET_REASON:
                choices.append(code)
                decisions.append("本次要使用哪个构建目标？")
                actions.append("zscope.config.apply")
                continue
            missing.append(code)
            questions.append(reason["message"])
            if "semantics" in code:
                actions.append("zscope.semantics.status")
                stage = v3["project_semantics"].get("workflow", {}).get("stage")
                if stage == "undeclared":
                    decisions.append("是否进行项目原语发现和人工审阅？")
            elif "compile" in code:
                actions.append("zscope.build.preflight")
            else:
                actions.append("zscope.config.apply")
        # Multiple targets are never startable together. The shared preparer
        # keeps their database diagnostics on each target, not on the envelope.
        for target in v3["targets"]:
            for message in target["messages"]:
                if message["code"] in missing:
                    continue
                warnings.append({"target_id": target["id"], **message})
        if not missing and not choices:
            actions.extend(not_run)

    return {
        "config": config,
        "preparation": prepared,
        "resources": resource_limits(),
        "readiness": {
            "missing_required": list(dict.fromkeys(missing)),
            "ambiguous_choices": choices,
            "suggested_questions": list(dict.fromkeys(decisions + questions)),
            "next_actions": list(dict.fromkeys(actions)),
        },
        "checks": {
            "unresolved_environment": unresolved,
            "human_decisions": list(dict.fromkeys(decisions)),
            "not_run": not_run,
            "warnings": warnings,
        },
    }
