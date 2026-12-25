"""Resolve cross-TU calls from observed Linux links or unique native definitions.

Recording rebuilds C/C++ objects and links them with the declared libraries.
Scanning reads the resulting receipt. Projects without recorded links can
resolve an exact external USR when it has only one current definition.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import threading
import sys
from pathlib import Path
from typing import Any, Iterable, Literal, Mapping

from .indexing_identity import (
    atomic_json,
    command_identity,
    dependencies_current,
    dependency_snapshot,
    digest_json,
    executable_identity,
    file_digest,
    load_commands,
    parse_depfile,
    InputValidator,
)

SCHEMA = "zscope.observed-link.v1"
DIRECTORY = ".zscope/link-targets"


def absolute(value: str, directory: Path) -> Path:
    return (directory / value).resolve()


def output_of(args: list[str], directory: Path) -> Path:
    if args.count("-o") != 1 or args.index("-o") + 1 >= len(args):
        raise ValueError("one explicit -o output is required")
    return absolute(args[args.index("-o") + 1], directory)


def elf(path: Path) -> dict[str, int]:
    with path.open("rb") as handle:
        header = handle.read(20)
    if len(header) != 20 or header[:4] != b"\x7fELF" or header[5] not in (1, 2):
        raise ValueError("link recording requires ELF objects and executable")
    endian: Literal["little", "big"] = "little" if header[5] == 1 else "big"
    return {
        "class": header[4],
        "endian": header[5],
        "machine": int.from_bytes(header[18:20], endian),
        "type": int.from_bytes(header[16:18], endian),
    }


def symbols(path: Path) -> dict[str, str]:
    run = subprocess.run(
        ["nm", "--defined-only", "--format=posix", str(path)],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    result: dict[str, str] = {}
    for line in run.stdout.splitlines():
        values = line.split()
        if len(values) >= 2:
            name, kind = values[:2]
            result[name] = kind
    return result


def _run(args: list[str], directory: Path) -> None:
    subprocess.run(args, cwd=directory, check=True, timeout=300)


def record_link(
    root: Path, database: Path, args: list[str], *, directory: Path | None = None
) -> dict[str, Any]:
    """Explicit developer command: rebuild selected objects, then record a real link."""
    if sys.platform != "linux":
        raise ValueError("link recording requires Linux user space")
    root, database = root.resolve(), database.resolve()
    directory = (directory or Path.cwd()).resolve()
    if not args or not re.fullmatch(
        r"(?:[\w-]*-)?(?:clang(?:\+\+)?|gcc|g\+\+|c\+\+|cc)(?:-\d+)?", Path(args[0]).name
    ):
        raise ValueError("a direct Linux C or C++ compiler driver is required")
    output = output_of(args, directory)
    objects = []
    libraries: list[Path] = []
    skip = -1
    for i, arg in enumerate(args[1:], 1):
        if i == skip:
            continue
        if arg == "-o":
            skip = i + 1
        elif arg.endswith(".o") and not arg.startswith("-"):
            objects.append(absolute(arg, directory))
        elif arg in {"-l", "-L"}:
            skip = i + 1
        elif not arg.startswith("-") and re.search(r"\.(?:a|so(?:\.\d+)*)$", arg):
            libraries.append(absolute(arg, directory))
        elif not (
            arg in {"-g", "-no-pie", "-pie", "-shared", "-pthread", "-fPIC", "-fPIE", "-rdynamic"}
            or arg.startswith(("-O", "-l", "-L", "-Wl,"))
        ):
            raise ValueError(f"unsupported link argument: {arg}")
    if not objects or len(set(objects)) != len(objects) or output in objects:
        raise ValueError("missing, duplicate or overlapping link inputs")
    rows = load_commands(database)
    selected = []
    for obj in objects:
        matches = []
        for row in rows:
            command = command_identity(row, database.parent)
            try:
                if output_of(command["arguments"], Path(command["directory"])) == obj:
                    matches.append(command)
            except ValueError:
                continue
        if len(matches) != 1:
            raise ValueError("object must select exactly one compilation command: " + str(obj))
        command = matches[0]
        argv = command["arguments"]
        if (
            Path(command["source"]).suffix.lower() not in {".c", ".cc", ".cpp", ".cxx", ".c++"}
            or "-c" not in argv
            or command["response_files"]
            or any(x.startswith(("-flto", "-fplugin", "-Xclang")) for x in argv)
        ):
            raise ValueError("only direct non-LTO C/C++ compilation is supported")
        selected.append((obj, command))
    store = root / DIRECTORY
    store.mkdir(parents=True, exist_ok=True)
    receipt_path = store / (digest_json(str(output)) + ".json")
    # A failed new build must not leave a receipt for the previous target.
    receipt_path.unlink(missing_ok=True)
    members: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="capture-", dir=store) as temporary:
        for i, (obj, command) in enumerate(selected):
            cwd = Path(command["directory"])
            argv = command["arguments"]
            dep = Path(temporary) / f"{i}.d"
            preprocess = []
            skip_next = False
            for arg in argv:
                if skip_next:
                    skip_next = False
                elif arg in {"-o", "-MF", "-MT", "-MQ"}:
                    skip_next = True
                elif arg not in {"-c", "-MD", "-MMD", "-MP"}:
                    preprocess.append(arg)
            _run([*preprocess, "-M", "-MF", str(dep)], cwd)
            before = dependency_snapshot(parse_depfile(dep, cwd))
            compiler = executable_identity(argv[0])
            version = subprocess.run(
                [argv[0], "--version"],
                cwd=cwd,
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            ).stdout
            clang = re.search(r"clang version ([0-9]+\.[0-9]+\.[0-9]+)", version)
            compiler["clang_version"] = clang.group(1) if clang else ""
            _run([*argv, "-MD", "-MF", str(dep)], cwd)
            after = dependency_snapshot(parse_depfile(dep, cwd))
            if before != after or "missing" in after.values():
                raise ValueError("compilation inputs changed during recording")
            object_elf = elf(obj)
            if object_elf["type"] != 1:
                raise ValueError("expected an ELF relocatable object")
            members.append(
                {
                    "object": str(obj),
                    "object_sha256": file_digest(obj),
                    "command": command,
                    "command_id": digest_json(command),
                    "compiler": compiler,
                    "dependencies": after,
                    "elf": object_elf,
                    "symbols": symbols(obj),
                }
            )
        linker = executable_identity(args[0])
        library_inputs = dependency_snapshot(libraries)
        _run(args, directory)
        if any(
            not dependencies_current(m["dependencies"])
            or file_digest(Path(m["object"])) != m["object_sha256"]
            for m in members
        ):
            raise ValueError("link inputs changed during recording")
        target_elf = elf(output)
        if target_elf["type"] not in {2, 3} or any(
            any(m["elf"][k] != target_elf[k] for k in ("class", "endian", "machine"))
            for m in members
        ):
            raise ValueError("incompatible ELF link inputs")
        receipt = {
            "schema": SCHEMA,
            "output": str(output),
            "sha256": file_digest(output),
            "directory": str(directory),
            "arguments": args,
            "linker_driver": linker,
            "elf": target_elf,
            "symbols": symbols(output),
            "libraries": library_inputs,
            "members": members,
        }
        receipt["target_id"] = digest_json(receipt)
        atomic_json(receipt_path, receipt)
    return receipt


def receipt_status(receipt: dict[str, Any], *, validator: InputValidator | None = None) -> str:
    try:
        deps = validator.dependencies if validator is not None else dependencies_current
        if receipt.get("libraries") and not deps(receipt["libraries"]):
            return "stale_link_library"
        if receipt.get("schema") != SCHEMA or receipt.get("target_id") != digest_json(
            {k: v for k, v in receipt.items() if k != "target_id"}
        ):
            return "invalid_link_receipt"
        if not receipt["members"] or not deps({str(receipt["output"]): receipt["sha256"]}):
            return "stale_link_output"
        for member in receipt["members"]:
            if not deps({str(member["object"]): member["object_sha256"]}) or not deps(
                member["dependencies"]
            ):
                return "stale_link_inputs"
            command = member["command"]
            current = command_identity(
                {
                    "file": command["source"],
                    "directory": command["directory"],
                    "arguments": command["arguments"],
                },
                Path(command["directory"]),
            )
            if digest_json(current) != member["command_id"]:
                return "stale_link_environment"
        return "current"
    except (KeyError, TypeError, ValueError, OSError):
        return "invalid_link_receipt"


class LinkedTargets:
    """Read-only binding of observed object memberships to current native instances."""

    def __init__(self, index: Any):
        self.index = index
        self.targets: list[dict[str, Any]] = []
        self.diagnostics: list[dict[str, Any]] = []
        self._cache_lock = threading.RLock()
        self._usr_def_builds_cache: dict[str, frozenset[str]] = {}
        self._usr_def_db_stamp: Any = None
        from ..common.layout import resolve_existing_or_new

        link_dir = resolve_existing_or_new(Path(index.project_root), DIRECTORY, ".zscope-link-targets")
        paths = sorted(link_dir.glob("*.json"))
        self._receipt_files: dict[Path, tuple[int, ...]] = {}
        runtime = getattr(index, "_job_runtime_outputs", None)
        if (
            runtime is not None
            and getattr(runtime, "_active", False)
            and getattr(runtime, "_all_indexed_contexts_complete", False)
            and isinstance(getattr(runtime, "_contexts", None), dict)
            and isinstance(getattr(runtime, "_navigation_contexts", None), dict)
        ):
            self.contexts = {**runtime._navigation_contexts, **runtime._contexts}
        else:
            self.contexts = {c["build_context_id"]: c for c in index.get_build_contexts()}
        by_command_id: dict[str, list[dict[str, Any]]] = {}
        for ctx in self.contexts.values():
            cmd_id = ctx.get("command_id")
            if cmd_id is not None:
                by_command_id.setdefault(cmd_id, []).append(ctx)
        validators: dict[str, InputValidator] = {}
        statuses: dict[str, str] = {}
        from .build_context import context_input_status, input_validation_pass

        sample_ctx = next(
            (c for c in self.contexts.values() if c.get("status") == "indexed"),
            next(iter(self.contexts.values()), None),
        )
        receipt_validator = (
            self._input_validator(sample_ctx, validators) if sample_ctx is not None else None
        )

        with input_validation_pass():
            for path in paths:
                try:
                    with path.open(encoding="utf-8") as stream:
                        self._receipt_files[path] = self._file_version(os.fstat(stream.fileno()))
                        receipt = json.load(stream)
                    if not isinstance(receipt, dict):
                        raise ValueError("link receipt must be an object")
                    reason = receipt_status(receipt, validator=receipt_validator)
                    bound = {}
                    for member in receipt.get("members", []) if reason == "current" else []:
                        matches = by_command_id.get(member["command_id"], ())
                        if len(matches) != 1:
                            reason = "link_member_instance_missing_or_ambiguous"
                            break
                        context = matches[0]
                        validator = self._input_validator(context, validators)
                        build = context["build_context_id"]
                        if build not in statuses:
                            statuses[build] = context_input_status(context, validator=validator)
                        reason = statuses[build]
                        if reason != "current":
                            break
                        observed = context.get("target", {})
                        pointer_bits = observed.get("target.pointer_bits")
                        triple = observed.get("target.triple", "")
                        machine = {"x86_64": 62, "aarch64": 183, "i386": 3, "i686": 3, "arm": 40}.get(
                            str(triple).split("-")[0]
                        )
                        if (
                            not machine
                            or machine != member["elf"]["machine"]
                            or pointer_bits != {1: 32, 2: 64}.get(member["elf"]["class"])
                        ):
                            reason = "link_native_abi_unverified"
                            break
                        if any(
                            member["dependencies"].get(
                                p, "missing" if Path(p).is_relative_to(Path(index.project_root)) else h
                            )
                            != h
                            for p, h in context["dependencies"].items()
                        ):
                            reason = "link_native_dependency_conflict"
                            break
                        bound[context["build_context_id"]] = member
                    abi_core = {
                        digest_json(
                            {
                                key: value
                                for key, value in self.contexts[k].get("target", {}).items()
                                if key != "target.libc"
                            }
                        )
                        for k in bound
                    }
                    libcs = {
                        str(self.contexts[k].get("target", {}).get("target.libc") or "")
                        for k in bound
                        if str(self.contexts[k].get("target", {}).get("target.libc") or "")
                    }
                    if reason == "current" and (len(abi_core) != 1 or len(libcs) > 1):
                        reason = "link_native_configuration_incompatible"
                    if reason == "current":
                        self.targets.append({"receipt": receipt, "members": bound, "path": str(path)})
                    self.diagnostics.append(
                        {"path": str(path), "target_id": receipt.get("target_id"), "status": reason}
                    )
                except (OSError, ValueError, KeyError, TypeError):
                    self.diagnostics.append({"path": str(path), "status": "invalid_link_receipt"})

    @staticmethod
    def _file_version(stat: os.stat_result) -> tuple[int, ...]:
        return (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)

    def refresh_if_receipts_changed(self) -> LinkedTargets:
        """Rediscover membership if a receipt was added, removed, replaced or edited."""
        directory = Path(self.index.project_root) / DIRECTORY
        try:
            current = {path: self._file_version(path.stat()) for path in directory.glob("*.json")}
        except OSError:
            return LinkedTargets(self.index)
        return self if current == self._receipt_files else LinkedTargets(self.index)


    def _knowledge_db(self) -> Any:
        from .knowledge_db import KnowledgeDB

        backend = getattr(self.index, "_backend", None)
        clang = getattr(backend, "_clang", None) or backend
        db = getattr(clang, "_db", None) or getattr(clang, "db", None)
        return db if isinstance(db, KnowledgeDB) else None

    @staticmethod
    def _knowledge_db_stamp(db: Any) -> Any:
        raw_path = getattr(db, "_db_path", None) or getattr(db, "db_path", None)
        if not raw_path:
            return None
        path = Path(raw_path)
        stamps: list[tuple[int, int, int, int] | None] = []
        for candidate in (path, Path(str(path) + "-wal")):
            try:
                st = candidate.stat()
                stamps.append((st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns))
            except OSError:
                stamps.append(None)
        return tuple(stamps)

    def _sync_usr_def_cache(self, db: Any) -> None:
        stamp = self._knowledge_db_stamp(db)
        with self._cache_lock:
            if stamp is None or stamp != self._usr_def_db_stamp:
                self._usr_def_builds_cache.clear()
                self._usr_def_db_stamp = stamp

    def preload_definition_builds(self, usrs: Iterable[str]) -> None:
        """Batch-index which BuildContexts define each USR via covering SQLite index."""
        db = self._knowledge_db()
        if db is None or not self.contexts:
            return
        self._sync_usr_def_cache(db)
        with self._cache_lock:
            missing = sorted({str(u) for u in usrs if u and str(u) not in self._usr_def_builds_cache})
        if not missing:
            return
        found: dict[str, set[str]] = {u: set() for u in missing}
        all_builds = sorted(self.contexts)
        try:
            conn = db._conn
            for b_off in range(0, len(all_builds), 400):
                b_chunk = all_builds[b_off : b_off + 400]
                b_ph = ",".join("?" for _ in b_chunk)
                for u_off in range(0, len(missing), 200):
                    u_chunk = missing[u_off : u_off + 200]
                    u_ph = ",".join("?" for _ in u_chunk)
                    sql = (
                        "SELECT DISTINCT owner_usr, context_id FROM compilation_facts "
                        f"WHERE context_id IN ({b_ph}) AND owner_usr IN ({u_ph}) "
                        "AND kind='program_function'"
                    )
                    for row in conn.execute(sql, [*b_chunk, *u_chunk]):
                        u = str(row[0] or "")
                        c = str(row[1] or "")
                        if u in found and c:
                            found[u].add(c)
        except Exception:
            return
        with self._cache_lock:
            for u, builds in found.items():
                self._usr_def_builds_cache[u] = frozenset(builds)

    def _candidate_definition_builds(self, usr: str, builds: set[str]) -> list[str]:
        db = self._knowledge_db()
        if db is None:
            return sorted(builds)
        self._sync_usr_def_cache(db)
        with self._cache_lock:
            cached = self._usr_def_builds_cache.get(usr)
        if cached is None:
            self.preload_definition_builds([usr])
            with self._cache_lock:
                cached = self._usr_def_builds_cache.get(usr)
        if cached is None:
            return sorted(builds)
        return sorted(builds & cached)

    def resolve(self, caller_build: str, usr: str, selected: str = "") -> dict[str, Any]:
        choices = [
            t
            for t in self.targets
            if caller_build in t["members"]
            and (not selected or t["receipt"]["target_id"] == selected)
        ]
        if not usr or not caller_build or caller_build not in self.contexts:
            return {"complete": False, "reason": "link_target_missing_or_ambiguous"}
        if not usr.startswith("c:@"):
            return {"complete": False, "reason": "non_external_c_function"}
        if choices:
            member_sets = [set(target["members"]) for target in choices]
            builds = set.union(*member_sets)
        elif selected or self.targets or self.diagnostics:
            return {"complete": False, "reason": "link_target_missing_or_ambiguous"}
        else:
            builds = set(self.contexts)
        from .build_context import context_input_status, input_validation_pass

        with input_validation_pass():
            validators: dict[str, InputValidator] = {}
            caller_ctx = self.contexts[caller_build]
            caller_validator = self._input_validator(caller_ctx, validators)
            if context_input_status(caller_ctx, validator=caller_validator) != "current":
                return {"complete": False, "reason": "stale_caller"}
            if choices:
                for target in choices:
                    receipt = target["receipt"]
                    caller_member = target["members"].get(caller_build)
                    if not caller_member:
                        return {"complete": False, "reason": "link_target_missing_or_ambiguous"}
                    if not caller_validator.dependencies(
                        {
                            str(receipt["output"]): receipt["sha256"],
                            str(caller_member["object"]): caller_member["object_sha256"],
                            **(receipt.get("libraries") or {}),
                        }
                    ):
                        return {"complete": False, "reason": "stale_link_inputs"}
            definitions = []
            for build in self._candidate_definition_builds(usr, builds):
                try:
                    facts = self.index.get_function_program_facts(usr, build_context_id=build)
                except (OSError, ValueError, KeyError):
                    return {"complete": False, "reason": "callee_inventory_unavailable"}
                bodies = facts.get("functions") or []
                if len(bodies) != 1 or not facts.get("complete"):
                    continue
                owner = bodies[0].get("owner") or {}
                if owner.get("usr") != usr:
                    continue
                if not owner.get("external_linkage", usr.startswith("c:@")):
                    return {"complete": False, "reason": "non_external_c_function"}
                target_ctx = self.contexts[build]
                target_validator = self._input_validator(target_ctx, validators)
                if context_input_status(target_ctx, validator=target_validator) != "current":
                    continue
                if choices and any(
                    not (m := target["members"].get(build))
                    or not target_validator.dependencies({str(m["object"]): m["object_sha256"]})
                    for target in choices
                ):
                    continue
                definitions.append((build, facts))
        if len(definitions) != 1:
            return {"complete": False, "reason": "linked_definition_missing_or_ambiguous"}
        build, facts = definitions[0]
        c_name = re.fullmatch(r"c:@F@(\w+)", usr)
        if (
            c_name
            and choices
            and any(
                target["receipt"]["symbols"].get(c_name[1]) not in {"T", "W", "I", "i"}
                or target["members"].get(build, {}).get("symbols", {}).get(c_name[1])
                not in {"T", "W", "I", "i"}
                for target in choices
            )
        ):
            return {"complete": False, "reason": "linked_definition_missing_or_ambiguous"}
        if choices and any(build not in target["members"] for target in choices):
            return {"complete": False, "reason": "link_target_missing_or_ambiguous"}
        result = dict(facts)
        if choices:
            target = choices[0]
            result["link_target"] = {
                "target_id": target["receipt"]["target_id"],
                "output": target["receipt"]["output"],
                "target_ids": sorted(t["receipt"]["target_id"] for t in choices),
                "members": sorted(target["members"]),
            }
        else:
            result["link_resolution"] = "unique_project_usr_fallback"
        return result

    def _input_validator(
        self,
        context: Mapping[str, Any],
        validators: dict[str, InputValidator],
    ) -> InputValidator:
        """Return one validator per live input namespace for this check.

        A scan job has already captured immutable namespace views.  Reusing
        those views avoids recursively walking every include directory for
        each link member while retaining the job/run/input fence.  Standalone
        callers still get a fresh content validator shared only within the
        current validation pass.
        """

        runtime = getattr(self.index, "_job_runtime_outputs", None)
        runtime_factory = getattr(runtime, "validator", None)
        build = str(context.get("build_context_id") or "")
        if getattr(runtime, "_active", False) and callable(runtime_factory) and build:
            key = f"runtime:{build}"
            if key not in validators:
                validators[key] = runtime_factory(context)
            return validators[key]

        from .build_context import active_input_validator

        active = active_input_validator(context)
        if active is not None:
            return active

        excluded = context.get("search_excludes", [])
        key = f"filesystem:{digest_json(excluded)}"
        if key not in validators:
            validators[key] = InputValidator(Path(path) for path in excluded)
        return validators[key]

    def current_many(self, selected: Iterable[str]) -> bool:
        """Revalidate several target identities in one shared filesystem pass."""

        required = {str(value) for value in selected if str(value)}
        if not required:
            return True
        validators: dict[str, InputValidator] = {}
        statuses: dict[str, str] = {}
        matched: set[str] = set()
        from .build_context import context_input_status

        sample_ctx = next(
            (c for c in self.contexts.values() if c.get("status") == "indexed"),
            next(iter(self.contexts.values()), None),
        )
        receipt_validator = (
            self._input_validator(sample_ctx, validators) if sample_ctx is not None else None
        )

        for target in self.targets:
            target_id = str(target["receipt"].get("target_id") or "")
            if target_id not in required:
                continue
            try:
                current = json.loads(Path(target["path"]).read_text(encoding="utf-8"))
                if (
                    current != target["receipt"]
                    or receipt_status(current, validator=receipt_validator) != "current"
                ):
                    return False
                for build in target["members"]:
                    context = self.contexts[build]
                    if build not in statuses:
                        statuses[build] = context_input_status(
                            context,
                            validator=self._input_validator(context, validators),
                        )
                    if statuses[build] != "current":
                        return False
                matched.add(target_id)
            except (OSError, ValueError, KeyError, TypeError):
                return False
        return matched == required

    def current(self, selected: str) -> bool:
        return self.current_many((selected,))
