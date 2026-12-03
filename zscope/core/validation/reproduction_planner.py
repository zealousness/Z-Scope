"""Session-owned reproduction from real compilation and recorded link targets.

Supports standalone TUs defining ``main`` as well as multi-TU programs recorded
via ``zscope-link-record`` when the link receipt and every member TU are
current. Never invents business inputs, rewrites business source, or writes
artifacts inside the target project directory.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sys
from threading import RLock
from typing import Any, Mapping, Sequence
from uuid import uuid4

from ...retrieval.build_context import context_input_status
from ...retrieval.indexing_identity import digest_json, file_digest
from ...retrieval.link_targets import DIRECTORY as LINK_DIRECTORY, LinkedTargets
from .dynamic_reproduction import (
    BuildSpec,
    BuildStep,
    COMPILER_FLAGS,
    DynamicReproductionError,
    DynamicReproductionPolicy,
    ExecutionPlan,
    SANITIZER_FAMILY_TOKENS,
    TSAN_FINDING_KINDS,
    UBSAN_FINDING_KINDS,
    UBSAN_NO_RECOVER_FLAG,
    attempt_dynamic_reproduction,
    bind_candidate,
    build_execution_plan,
    families_match,
)

_COMPILER_DRIVER_RE = re.compile(r"(?:clang\+\+|clang|gcc|g\+\+|cc|c\+\+)(?:-\d+)?")


class SessionReproductionPlanner:
    def __init__(self, config: Any, code_index: Any = None):
        self.config = config
        self.code_index = code_index
        self.root = Path(config.project.project_root).resolve()
        self.artifact_root = (
            Path(config.analysis.snapshot_dir).resolve() / "reproductions" / uuid4().hex
        )
        self._lock = RLock()
        self._plans: dict[str, ExecutionPlan] = {}

    def attach_index(self, code_index: Any) -> None:
        with self._lock:
            if self.code_index is not None and self.code_index is not code_index:
                raise ValueError("reproduction_session_index_changed")
            self.code_index = code_index

    def attempt(self, issue: dict[str, Any], policy: DynamicReproductionPolicy) -> None:
        if not policy.enabled:
            return
        # Plan/build directories and receipts belong to this scan. Serialize the
        # strategy; entry workers cannot overwrite another witness.
        with self._lock:
            try:
                plan = self.plan(issue, policy)
            except (DynamicReproductionError, OSError, ValueError) as exc:
                issue["dynamic_reproduction_attempt"] = {
                    "status": "plan_unavailable",
                    "reason": str(exc),
                }
                return
            if plan is None:
                return
            outcome = attempt_dynamic_reproduction(issue, policy=policy, provider=lambda *_: plan)
            if outcome is not None:
                self._write(Path(plan.run_cwd) / "result.json", outcome.to_dict())
            issue.setdefault("dynamic_reproduction_attempt", {})[
                "artifact_directory"
            ] = plan.run_cwd

    def plan(
        self, issue: dict[str, Any], policy: DynamicReproductionPolicy
    ) -> ExecutionPlan | None:
        if sys.platform != "linux":
            raise DynamicReproductionError("automatic_reproduction_requires_linux")
        sanitizer = self._select_sanitizer(issue)
        getter = getattr(self.code_index, "get_build_contexts", None)
        contexts = getter() if callable(getter) else []
        location = str(issue.get("location") or issue.get("file_path") or issue.get("file") or "")
        path = Path(re.sub(r":\d+(?::\d+)?$", "", location))
        path = (path if path.is_absolute() else self.root / path).resolve()
        selected = str(issue.get("build_context_id") or "")
        contexts = [
            context
            for context in contexts
            if (not selected or context.get("build_context_id") == selected)
            and str(path) in context.get("dependencies", {})
        ]
        if len(contexts) != 1:
            raise DynamicReproductionError("ambiguous_or_missing_build_context")
        context = contexts[0]
        status = context_input_status(context)
        if status != "current":
            raise DynamicReproductionError(status)
        context_id = str(context["build_context_id"])
        command = context["command"]
        source = Path(command["source"])

        linked_resolution = self._resolve_linked_target(context, source, issue)
        if linked_resolution is not None:
            return self._plan_linked(
                issue,
                policy,
                sanitizer=sanitizer,
                path=path,
                context=context,
                target=linked_resolution[0],
                linked=linked_resolution[1],
            )
        return self._plan_standalone(
            issue,
            policy,
            sanitizer=sanitizer,
            path=path,
            context=context,
            source=source,
        )

    @staticmethod
    def _select_sanitizer(issue: Mapping[str, Any]) -> str:
        family = str(
            issue.get("defect_class")
            or issue.get("category")
            or issue.get("subcategory")
            or issue.get("vuln_type")
            or issue.get("cwe")
            or issue.get("cwe_id")
            or ""
        )
        kinds = [kind for kind in SANITIZER_FAMILY_TOKENS if families_match(kind, family)]
        if not kinds:
            raise DynamicReproductionError("defect_family_has_no_sanitizer_strategy")
        kind_set = set(kinds)
        if kind_set <= TSAN_FINDING_KINDS:
            return "tsan"
        if kind_set <= UBSAN_FINDING_KINDS:
            return "ubsan"
        return "asan"

    @staticmethod
    def _resolve_compiler(driver: str) -> str:
        compiler = shutil.which(driver)
        if not compiler or not _COMPILER_DRIVER_RE.fullmatch(Path(driver).name):
            raise DynamicReproductionError("unsupported_compiler_driver")
        return compiler

    def _resolve_linked_target(
        self,
        context: Mapping[str, Any],
        source: Path,
        issue: Mapping[str, Any],
    ) -> tuple[dict[str, Any], LinkedTargets] | None:
        link_dir = self.root / LINK_DIRECTORY
        if not link_dir.is_dir():
            return None
        receipt_paths = sorted(link_dir.glob("*.json"))
        if not receipt_paths:
            return None
        linked = LinkedTargets(self.code_index)
        context_id = str(context["build_context_id"])
        selected_target = str(issue.get("link_target_id") or "")
        matching = [
            target
            for target in linked.targets
            if context_id in target["members"]
            and (not selected_target or target["receipt"]["target_id"] == selected_target)
        ]
        if len(matching) > 1:
            raise DynamicReproductionError("ambiguous_link_target")
        if len(matching) == 1:
            return matching[0], linked
        # Fail closed when a stale, conflicting, or invalid receipt exists for
        # this TU (or when an unreadable receipt prevents proving membership).
        command_id = str(context.get("command_id") or "")
        source_str = str(source)
        unmatched_noncurrent: list[str] = []
        for diag in linked.diagnostics:
            diag_status = str(diag.get("status") or "")
            if diag_status == "current":
                continue
            unmatched_noncurrent.append(diag_status)
            diag_path = Path(str(diag.get("path") or ""))
            try:
                raw = json.loads(diag_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                raise DynamicReproductionError(diag_status or "invalid_link_receipt") from None
            if not isinstance(raw, dict):
                raise DynamicReproductionError(diag_status or "invalid_link_receipt")
            members = raw.get("members")
            if not isinstance(members, list):
                raise DynamicReproductionError(diag_status or "invalid_link_receipt")
            for member in members:
                if not isinstance(member, Mapping):
                    continue
                member_cmd = member.get("command")
                member_src = str(member_cmd.get("source") or "") if isinstance(member_cmd, Mapping) else ""
                if (command_id and member.get("command_id") == command_id) or (
                    member_src and member_src == source_str
                ):
                    raise DynamicReproductionError(diag_status)
        if selected_target:
            raise DynamicReproductionError("link_target_missing_or_ambiguous")
        # If no receipt matched this TU and a non-current link receipt exists
        # while this TU does not even define a standalone main, surface the
        # link failure instead of masking it.
        if unmatched_noncurrent and not self._has_standalone_main(source, context_id):
            raise DynamicReproductionError(unmatched_noncurrent[0])
        return None

    def _has_standalone_main(self, source: Path, context_id: str) -> bool:
        facts = self.code_index.get_function_program_facts(
            "main", source.relative_to(self.root).as_posix(), build_context_id=context_id
        )
        return bool(facts.get("complete") and len(facts.get("functions", [])) == 1)

    def _resolve_object_witness(
        self,
        *,
        sanitizer: str,
        candidate_facts: Mapping[str, Any],
        binding_object: str,
        path: Path,
        site_line: int,
        caller_facts_list: Sequence[Mapping[str, Any]] = (),
    ) -> Any:
        from ...semantics.resource_identity import (
            native_heap_witness,
            native_linked_heap_witness,
            native_ubsan_witness,
        )

        if sanitizer == "ubsan":
            return native_ubsan_witness(
                candidate_facts,
                name=binding_object,
                site_file=str(path),
                site_line=site_line,
            )
        witness = native_heap_witness(
            candidate_facts,
            name=binding_object,
            site_file=str(path),
            site_line=site_line,
        )
        if witness is None and caller_facts_list:
            witness = native_linked_heap_witness(
                candidate_facts,
                list(caller_facts_list),
                name=binding_object,
                site_file=str(path),
                site_line=site_line,
            )
        return witness

    def _plan_standalone(
        self,
        issue: dict[str, Any],
        policy: DynamicReproductionPolicy,
        *,
        sanitizer: str,
        path: Path,
        context: Mapping[str, Any],
        source: Path,
    ) -> ExecutionPlan:
        context_id = str(context["build_context_id"])
        command = context["command"]
        if not self._has_standalone_main(source, context_id):
            raise DynamicReproductionError("standalone_program_entry_unavailable")
        arguments = self._arguments(command)
        compiler = self._resolve_compiler(arguments[0])
        issue.setdefault(
            "project_id", str(getattr(self.config.project, "project_id", "") or self.root)
        )
        issue.setdefault("source_revision", digest_json(context["dependencies"]))
        issue.setdefault("dependency_code_hash", digest_json(context["dependencies"]))
        issue["build_context_id"] = context_id
        binding = bind_candidate(issue)
        candidate_facts = self.code_index.get_function_program_facts(
            str(issue.get("function") or "main"),
            path.relative_to(self.root).as_posix(),
            build_context_id=context_id,
        )
        object_witness = self._resolve_object_witness(
            sanitizer=sanitizer,
            candidate_facts=candidate_facts,
            binding_object=binding.object_identity,
            path=path,
            site_line=binding.site_line,
        )
        key = digest_json({"binding": binding.to_dict(), "sanitizer": sanitizer})
        if key in self._plans:
            return self._plans[key]
        directory = self.artifact_root / key
        directory.mkdir(parents=True, exist_ok=True)
        binary = directory / "program"
        build_arguments = self._build_arguments(arguments, command, compiler, binary, sanitizer)
        dependencies = dict(context["dependencies"])
        dependencies.update(command.get("response_files") or {})
        dependencies[compiler] = file_digest(Path(compiler))
        inputs = sorted(dependencies)
        plan = build_execution_plan(
            binding,
            provider_kind=sanitizer,
            provider_name=f"{sanitizer}-runner",
            provider_version="1",
            run_argv=[str(binary)],
            run_cwd=str(directory),
            # The original main is the harness. No synthetic initialization,
            # stub, copied implementation or business-source modification.
            harness_ref=str(source),
            harness_digest=dependencies[str(source)],
            binary_path=str(binary),
            binary_digest="",
            toolchain_id=digest_json({"driver": compiler, "digest": dependencies[compiler]}),
            build_configuration=digest_json({"context": context_id, "argv": build_arguments}),
            input_refs=inputs,
            input_digests=[dependencies[input_path] for input_path in inputs],
            env_allowlist={
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                **command.get("environment", {}),
            },
            timeout_seconds=policy.timeout_seconds,
            memory_limit_mb=policy.memory_limit_mb,
            isolation=policy.isolation,
            max_replays=policy.max_replays,
            build=BuildSpec(
                tuple(build_arguments), command["directory"], policy.build_timeout_seconds
            ),
            allowed_exec_roots=tuple(
                sorted(
                    {
                        str(directory),
                        command["directory"],
                        *(str(Path(input_path).parent) for input_path in inputs),
                        *(str(Path(input_path).resolve().parent) for input_path in inputs),
                    }
                )
            ),
            object_witness=object_witness,
            require_exact_object=True,
        )
        self._write(directory / "plan.json", plan.to_dict())
        self._plans[key] = plan
        return plan

    def _plan_linked(
        self,
        issue: dict[str, Any],
        policy: DynamicReproductionPolicy,
        *,
        sanitizer: str,
        path: Path,
        context: Mapping[str, Any],
        target: Mapping[str, Any],
        linked: LinkedTargets,
    ) -> ExecutionPlan:
        receipt = target["receipt"]
        target_id = str(receipt["target_id"])
        if not linked.current(target_id):
            raise DynamicReproductionError("stale_link_inputs")
        if receipt.get("symbols", {}).get("main") != "T":
            raise DynamicReproductionError("linked_program_entry_unavailable")
        members_by_cmd_id = {
            member["command_id"]: (ctx_id, member)
            for ctx_id, member in target["members"].items()
        }
        ordered_members: list[tuple[str, Mapping[str, Any], Mapping[str, Any], list[str], str]] = []
        entry_members: list[tuple[str, Path]] = []
        for member in receipt["members"]:
            pair = members_by_cmd_id.get(member["command_id"])
            if pair is None:
                raise DynamicReproductionError("link_member_instance_missing_or_ambiguous")
            member_ctx_id, member_rec = pair
            member_ctx = linked.contexts.get(member_ctx_id)
            if member_ctx is None:
                raise DynamicReproductionError("link_member_instance_missing_or_ambiguous")
            member_status = context_input_status(member_ctx)
            if member_status != "current":
                raise DynamicReproductionError(member_status)
            member_cmd = member_ctx["command"]
            member_args = self._arguments(member_cmd)
            member_compiler = self._resolve_compiler(member_args[0])
            member_source = Path(member_cmd["source"])
            if str(member_source) not in member_ctx.get("dependencies", {}):
                raise DynamicReproductionError("stale_build_dependencies")
            ordered_members.append(
                (member_ctx_id, member_ctx, member_rec, member_args, member_compiler)
            )
            if member_rec.get("symbols", {}).get("main") == "T":
                if self._has_standalone_main(member_source, member_ctx_id):
                    entry_members.append((member_ctx_id, member_source))
        if len(entry_members) != 1:
            raise DynamicReproductionError("linked_program_entry_unavailable")
        _entry_ctx_id, entry_source = entry_members[0]
        linker_args_raw = list(receipt.get("arguments") or [])
        if not linker_args_raw:
            raise DynamicReproductionError("invalid_link_receipt")
        linker_compiler = self._resolve_compiler(linker_args_raw[0])

        context_id = str(context["build_context_id"])
        dependencies: dict[str, str] = {}
        env_allowlist: dict[str, str] = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        compiler_identities: list[dict[str, str]] = []
        for _member_ctx_id, member_ctx, _member_rec, _member_args, member_compiler in ordered_members:
            member_cmd = member_ctx["command"]
            for dep_path, dep_digest in member_ctx["dependencies"].items():
                existing = dependencies.get(dep_path)
                if existing is not None and existing != dep_digest:
                    raise DynamicReproductionError("link_native_dependency_conflict")
                dependencies[dep_path] = dep_digest
            for rf_path, rf_digest in (member_cmd.get("response_files") or {}).items():
                existing = dependencies.get(rf_path)
                if existing is not None and existing != rf_digest:
                    raise DynamicReproductionError("link_native_dependency_conflict")
                dependencies[rf_path] = rf_digest
            comp_digest = file_digest(Path(member_compiler))
            dependencies[member_compiler] = comp_digest
            compiler_identities.append({"driver": member_compiler, "digest": comp_digest})
            env_allowlist.update(member_cmd.get("environment", {}))
        linker_digest = file_digest(Path(linker_compiler))
        dependencies[linker_compiler] = linker_digest
        receipt_path = str(target["path"])
        dependencies[receipt_path] = file_digest(Path(receipt_path))

        issue.setdefault(
            "project_id", str(getattr(self.config.project, "project_id", "") or self.root)
        )
        issue.setdefault("source_revision", digest_json(dependencies))
        issue.setdefault("dependency_code_hash", digest_json(dependencies))
        issue["build_context_id"] = context_id
        binding = bind_candidate(issue)

        candidate_facts = self.code_index.get_function_program_facts(
            str(issue.get("function") or "main"),
            path.relative_to(self.root).as_posix(),
            build_context_id=context_id,
        )
        caller_facts_list: list[Mapping[str, Any]] = []
        if sanitizer != "ubsan":
            for member_ctx_id, member_ctx, member_rec, _member_args, _member_compiler in ordered_members:
                if member_ctx_id == context_id:
                    continue
                member_rel = Path(member_ctx["command"]["source"]).relative_to(self.root).as_posix()
                for sym_name, sym_kind in sorted((member_rec.get("symbols") or {}).items()):
                    if sym_kind != "T":
                        continue
                    caller_facts = self.code_index.get_function_program_facts(
                        sym_name, member_rel, build_context_id=member_ctx_id
                    )
                    if caller_facts.get("complete"):
                        caller_facts_list.append(caller_facts)

        object_witness = self._resolve_object_witness(
            sanitizer=sanitizer,
            candidate_facts=candidate_facts,
            binding_object=binding.object_identity,
            path=path,
            site_line=binding.site_line,
            caller_facts_list=caller_facts_list,
        )

        key = digest_json(
            {"binding": binding.to_dict(), "sanitizer": sanitizer, "target_id": target_id}
        )
        if key in self._plans:
            return self._plans[key]
        directory = self.artifact_root / key
        directory.mkdir(parents=True, exist_ok=True)
        binary = directory / "program"

        steps: list[BuildStep] = []
        obj_paths: list[Path] = []
        build_dirs: set[str] = {str(directory), str(receipt["directory"])}
        for idx, (_m_ctx_id, member_ctx, _m_rec, member_args, member_compiler) in enumerate(
            ordered_members
        ):
            member_cmd = member_ctx["command"]
            obj_path = directory / f"tu_{idx}.o"
            compile_args = self._compile_object_arguments(
                member_args, member_cmd, member_compiler, obj_path, sanitizer
            )
            steps.append(BuildStep(tuple(compile_args), member_cmd["directory"]))
            obj_paths.append(obj_path)
            build_dirs.add(str(member_cmd["directory"]))

        link_args = self._link_arguments(
            linker_args_raw, linker_compiler, obj_paths, binary, sanitizer
        )
        steps.append(BuildStep(tuple(link_args), str(receipt["directory"])))

        inputs = sorted(dependencies)
        plan = build_execution_plan(
            binding,
            provider_kind=sanitizer,
            provider_name=f"{sanitizer}-runner",
            provider_version="1",
            run_argv=[str(binary)],
            run_cwd=str(directory),
            harness_ref=str(entry_source),
            harness_digest=dependencies[str(entry_source)],
            binary_path=str(binary),
            binary_digest="",
            toolchain_id=digest_json(
                {
                    "linker": {"driver": linker_compiler, "digest": linker_digest},
                    "compilers": compiler_identities,
                }
            ),
            build_configuration=digest_json(
                {
                    "context": context_id,
                    "target_id": target_id,
                    "steps": [step.to_dict() for step in steps],
                }
            ),
            input_refs=inputs,
            input_digests=[dependencies[input_path] for input_path in inputs],
            env_allowlist=env_allowlist,
            timeout_seconds=policy.timeout_seconds,
            memory_limit_mb=policy.memory_limit_mb,
            isolation=policy.isolation,
            max_replays=policy.max_replays,
            build=BuildSpec(
                tuple(link_args),
                str(receipt["directory"]),
                policy.build_timeout_seconds,
                steps=tuple(steps),
            ),
            allowed_exec_roots=tuple(
                sorted(
                    {
                        *build_dirs,
                        *(str(Path(input_path).parent) for input_path in inputs),
                        *(str(Path(input_path).resolve().parent) for input_path in inputs),
                    }
                )
            ),
            object_witness=object_witness,
            require_exact_object=True,
        )
        self._write(directory / "plan.json", plan.to_dict())
        self._plans[key] = plan
        return plan

    @staticmethod
    def _write(path: Path, value: Mapping[str, Any]) -> None:
        temp = path.with_suffix(path.suffix + ".tmp")
        temp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        temp.replace(path)

    @staticmethod
    def _arguments(command: Mapping[str, Any]) -> list[str]:
        def expand(arguments: list[str], seen: frozenset[str]) -> list[str]:
            result = []
            for arg in arguments:
                if not arg.startswith("@"):
                    result.append(arg)
                    continue
                path = Path(arg[1:])
                path = (path if path.is_absolute() else Path(command["directory"]) / path).resolve()
                if str(path) in seen or len(seen) >= 16:
                    raise DynamicReproductionError("recursive_response_file")
                result.extend(
                    expand(shlex.split(path.read_text(encoding="utf-8")), seen | {str(path)})
                )
            return result

        return expand(list(command["arguments"]), frozenset())

    @staticmethod
    def _sanitizer_flags(sanitizer: str) -> list[str]:
        if sanitizer == "tsan":
            return [COMPILER_FLAGS["tsan"]]
        if sanitizer == "ubsan":
            return [COMPILER_FLAGS["ubsan"], UBSAN_NO_RECOVER_FLAG]
        return [COMPILER_FLAGS["asan"]]

    @staticmethod
    def _strip_compile_arguments(arguments: list[str], compiler: str) -> list[str]:
        # Only true optimization levels are replaced by the plan's -O0. Anything
        # else starting with "-O" (e.g. the -ObjC/-ObjC++ language modes) carries
        # program semantics and must survive the rewrite.
        optimization_level = re.compile(r"-O(?:[0-9]+|s|z|g|fast|none)?")
        result = [compiler]
        pending = False
        for argument in arguments[1:]:
            if pending:
                pending = False
                continue
            if argument in {"-o", "-MF", "-MT", "-MQ", "-dependency-file"}:
                pending = True
                continue
            if argument in {"-c", "-MD", "-MMD", "-MP", "-MG"}:
                continue
            if optimization_level.fullmatch(argument):
                continue
            if argument.startswith(("-fsanitize=", "-fno-sanitize=")):
                # The plan's sanitizer replaces the original selection.
                continue
            if argument.startswith(("-fsanitize", "-fno-sanitize")):
                # Modifier flags were chosen for the original sanitizer
                # configuration and could mask or alter the plan's own
                # sanitizer semantics; the strategy stays an explicit gap
                # instead of building something the plan does not describe.
                raise DynamicReproductionError("unsupported_sanitizer_option:" + argument)
            if argument.startswith(("-MF", "-MT", "-MQ")):
                continue
            if argument.startswith(
                (
                    "-save-temps",
                    "-fprofile",
                    "--coverage",
                    "-coverage",
                    "-MJ",
                    "-serialize-diagnostics",
                    "-ftime-trace",
                    "-fsyntax-only",
                    "-emit-llvm",
                    "-objcmt-",
                    "-fsave-optimization-record",
                    "-foptimization-record-file",
                    "-fmodule-output",
                )
            ) or argument in {"-E", "-S", "-M", "-MM"}:
                raise DynamicReproductionError("unsupported_build_mode:" + argument)
            # Lowercase "-o*" is an output specification to clang/gcc drivers
            # (both parse "-objc" as "-o bjc"); the registered semantic options
            # starting with "object"/"order_" pass through untouched.
            if argument.startswith("-o") and not argument.startswith(("-object", "-order_")):
                continue
            result.append(argument)
        if pending:
            raise DynamicReproductionError("incomplete_build_arguments")
        return result

    @classmethod
    def _build_arguments(
        cls,
        arguments: list[str],
        command: Mapping[str, Any],
        compiler: str,
        binary: Path,
        sanitizer: str,
    ) -> list[str]:
        result = cls._strip_compile_arguments(arguments, compiler)
        result.extend(
            [
                *cls._sanitizer_flags(sanitizer),
                "-g",
                "-O0",
                "-fno-omit-frame-pointer",
                "-o",
                str(binary),
            ]
        )
        return result

    @classmethod
    def _compile_object_arguments(
        cls,
        arguments: list[str],
        command: Mapping[str, Any],
        compiler: str,
        obj_path: Path,
        sanitizer: str,
    ) -> list[str]:
        result = cls._strip_compile_arguments(arguments, compiler)
        result.extend(
            [
                "-c",
                *cls._sanitizer_flags(sanitizer),
                "-g",
                "-O0",
                "-fno-omit-frame-pointer",
                "-o",
                str(obj_path),
            ]
        )
        return result

    @classmethod
    def _link_arguments(
        cls,
        receipt_arguments: list[str],
        linker_compiler: str,
        obj_paths: list[Path],
        binary: Path,
        sanitizer: str,
    ) -> list[str]:
        result = [linker_compiler]
        skip_next = False
        for arg in receipt_arguments[1:]:
            if skip_next:
                skip_next = False
                continue
            if arg == "-o":
                skip_next = True
                continue
            if arg in {"-pie", "-no-pie"}:
                result.append(arg)
        result.extend(str(obj_path) for obj_path in obj_paths)
        result.extend(
            [
                *cls._sanitizer_flags(sanitizer),
                "-g",
                "-O0",
                "-fno-omit-frame-pointer",
                "-o",
                str(binary),
            ]
        )
        return result
