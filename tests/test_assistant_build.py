import json
from pathlib import Path
import shutil
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
import yaml

from zscope.config.v3 import parse_user_config_v3_document, public_json_schema
from zscope.mcp.assistant import AssistantProvider
from zscope.orchestration.build_preflight import BuildPreflightService
from zscope.retrieval.build_llvm import BitcodeBuilder
from zscope.retrieval.compile_commands_prepare import prepare_compile_commands
from zscope.retrieval.compiler_compat import expand_arguments
from zscope.retrieval.link_targets import record_link
from zscope.web.projects import ProjectLibrary


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("Z_SCOPE_BITCODE_MEMORY_MB", "256")
    root = tmp_path / "src"
    root.mkdir()
    compiler = shutil.which("clang-18") or shutil.which("clang")
    assert compiler and shutil.which("llvm-link")
    rows = []
    for name in ("server", "admin_cli"):
        (root / (name + ".c")).write_text("int main(void){return 0;}\n")
        rows.append(
            {
                "directory": str(root),
                "file": name + ".c",
                "arguments": [compiler, "-c", name + ".c", "-o", name + ".o"],
            }
        )
    db = root / "compile_commands.json"
    db.write_text(json.dumps(rows))
    library = ProjectLibrary(tmp_path / "registry.json")
    opened = library.create(
        {
            "directory": str(root),
            "language": "c_cpp",
            "compile_commands": db.name,
            "model": "fixture",
            "base_url": "http://localhost:1/v1",
            "api_key": "fixture",
        }
    )
    config = root / "zscope.yaml"
    doc = yaml.safe_load(config.read_text())
    doc["indexing"] = {"backend": "unified"}
    config.write_text(yaml.safe_dump(doc))
    return root, db, rows, opened, library


def test_rsp_forwarding_and_original_derivation(project):
    root, db, rows, *_ = project
    source = root / "flags.rsp"
    source.write_text(
        "-march=native -Xclang -fstack-usage -Xassembler -fstack-usage -Xlinker -fstack-usage -Wp,-fstack-usage -fstack-usage --param foo -mpreferred-stack-boundary=4"
    )
    rows[0]["arguments"][1:1] = ["@flags.rsp"]
    db.write_text(json.dumps(rows))
    rules = {
        "strip_flags": ["-fstack-usage", "-mpreferred-stack-boundary=4"],
        "strip_flag_pairs": ["--param"],
        "replace_flags": {"-march=native": "-march=x86-64"},
        "extra_flags": ["-DTEST"],
    }
    receipt = prepare_compile_commands(db, [], compile_flags=rules)
    args = expand_arguments(json.loads(db.read_bytes())[0]["arguments"], root)
    assert args.count("-fstack-usage") == 3 and "-Wp,-fstack-usage" in args
    assert "-march=x86-64" in args and "--param" not in args and "server.c" in args
    assert "-DTEST" in args
    second = prepare_compile_commands(db, [], compile_flags={})
    assert second.compile_flags_digest != receipt.compile_flags_digest
    assert json.loads(db.read_bytes()) == rows


def test_real_recorded_targets_and_local_recompile(project):
    root, db, rows, *_ = project
    rows[0]["arguments"].insert(1, "-DLOCAL=1")
    db.write_text(json.dumps(rows))

    def build(rules):
        builder = BitcodeBuilder(root, db, compile_flags=rules)
        return builder, builder.build(project_root=root)

    merged, before = build({})
    assert not before and merged.failed_links
    assert merged._manifest["duplicate_external_symbols"]["default"][0]["symbol"] == "main"
    for row in rows:
        name = Path(row["file"]).stem
        record_link(root, db, [row["arguments"][0], name + ".o", "-o", name], directory=root)
    # Recording creates ELF objects in the include namespace. Warm that changed input first.
    baseline, linked = build({})
    assert len(linked) == 2
    builder, paths = build({"strip_flags": ["-DLOCAL=1"]})
    assert len(paths) == 2 and len(builder._manifest["analysis_tasks"]) == 2
    for path in paths.values():
        assert "main" in subprocess.check_output(["llvm-nm", str(path)], text=True)
    attempts = builder._manifest["attempts"].values()
    assert {Path(row["source"]).stem: row["status"] for row in attempts} == {
        "server": "compiled",
        "admin_cli": "reused",
    }


def test_preflight_states_and_prompt(project):
    root, db, rows, opened, library = project
    provider = AssistantProvider(library)
    pid = opened["project"]["project_id"]

    def call(name, **kw):
        return provider.call_tool("zscope." + name, {"project_id": pid, **kw})

    assert call("build.preflight", level="quick")["headers_reachable"]
    path = root / "server.c"
    path.write_text('#include "absent.h"\n')
    quick = call("build.preflight", level="quick")
    assert quick["parameters_passed"] and quick["headers_reachable"] is False
    assert quick["diagnostics"][0]["category"] == "missing_headers_or_source_error"
    path.write_text("int main(void){return 0;}\n")
    assert call("build.preflight", level="deep")["state"] == "checking"
    deadline = time.monotonic() + 70
    while (deep := call("build.diagnostics")["deep"])[
        "state"
    ] == "checking" and time.monotonic() < deadline:
        time.sleep(0.1)
    assert deep["state"] == "needs_attention", deep
    assert deep["diagnostics"][0]["category"] == "duplicate_external_symbols"
    for row in rows:
        name = Path(row["file"]).stem
        call("build.record_links", command=[row["arguments"][0], name + ".o", "-o", name])
    from datetime import datetime, timedelta, timezone
    from zscope.orchestration.jobs.schedules import ScanScheduleService

    call("semantics.skip", reason="user_declined_discovery")
    schedules = ScanScheduleService(
        root / "zscope.yaml", spawn_daemon=False, assistant_preflight=True
    )
    scheduled = schedules.create(
        request_id="later",
        scan_depth="fast",
        end_mode="complete",
        start_at=(datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(),
    )
    assert scheduled.status_code == 202, scheduled.payload
    assert scheduled.payload["schedule"]["preflight"]["state"] == "checking"
    deadline = time.monotonic() + 60
    while (deep := call("build.diagnostics")["deep"])[
        "state"
    ] == "checking" and time.monotonic() < deadline:
        time.sleep(0.1)
    assert deep["state"] == "ready", deep
    assert deep["targets"] and deep["diagnostics"][0]["resolved"]
    for evidence in deep["diagnostics"][0]["providers"]:
        assert evidence["build_context_id"] and evidence["arguments"] and evidence["basis"]
    schedules.tick()
    assert schedules.list().payload["schedules"][0]["preflight"]["state"] == "ready"
    db.unlink()
    assert (
        call("build.preflight", level="quick")["diagnostics"][0]["category"] == "missing_compile_db"
    )
    (root / "original.json").write_text(json.dumps(rows))
    (root / "Makefile").write_text("all:\n\tcp original.json compile_commands.json\n")
    assert call("build.run_compile_db", command=["make"])["state"] == "checking"
    deadline = time.monotonic() + 30
    while (compile_db := call("build.diagnostics")["compile_db"])[
        "state"
    ] == "checking" and time.monotonic() < deadline:
        time.sleep(0.1)
    assert compile_db["state"] == "ready" and "cp original.json" in compile_db["log_tail"]
    prompt = provider.get_prompt(provider.list_prompts()[0]["name"])
    assert "3 轮" in prompt["messages"][0]["content"]["text"]
    doc = yaml.safe_load((root / "zscope.yaml").read_text())
    doc["indexing"] = {"backend": "clang"}
    call("config.apply", config=doc)
    assert call("build.preflight", level="deep")["svf_skipped"]
    doc["project"] = {"language": "java", "targets": [{"id": "java"}]}
    doc["indexing"] = {"backend": "java_source", "compile_flags": {}}
    with pytest.raises(ValueError, match="compile_flags"):
        parse_user_config_v3_document(root / "zscope.yaml", doc)
    props = public_json_schema()["properties"]["indexing"]["properties"]["compile_flags"][
        "properties"
    ]
    assert set(props) == {"strip_flags", "strip_flag_pairs", "extra_flags", "replace_flags"}


def test_real_cmake_database_published_to_configured_target(project):
    from zscope.orchestration.build_preflight import BuildPreflightService

    root, db, _, _, _ = project
    db.unlink()
    (root / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.16)\nproject(quick C)\nadd_executable(server server.c)\n"
    )
    service = BuildPreflightService(root / "zscope.yaml")
    job = service.launch("compile_db", command=["cmake", "-S", ".", "-B", "build"])
    deadline = time.monotonic() + 30
    while (job := service.diagnostics()["compile_db"])[
        "state"
    ] == "checking" and time.monotonic() < deadline:
        time.sleep(0.1)
    assert job["state"] == "ready", job
    assert Path(job["generated_from"]) == root / "build" / "compile_commands.json"
    assert len(json.loads(db.read_bytes())) == 1
    assert service.quick()["headers_reachable"]


def test_refresh_existing_database_with_bear_and_quick_sample_counts(project, monkeypatch):
    root, db, rows, *_ = project
    build = BuildPreflightService(root / "zscope.yaml")
    compile_rows = []
    for index in range(7):
        compile_rows.append(
            {**rows[0], "arguments": [*rows[0]["arguments"], "-DOPTION=" + str(index)]}
        )
    db.write_text(json.dumps(compile_rows))
    quick = build.quick()
    assert quick["sampled_contexts"] == 4 and quick["total_contexts"] == 7
    commands = []

    def capture(cmd, **kwargs):
        commands.append(cmd)
        assert cmd[0:2] == ["bear", "--output"]
        Path(cmd[2]).write_text(json.dumps([rows[len(commands) - 1]]))

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/bear" if name == "bear" else None)
    monkeypatch.setattr(subprocess, "run", capture)
    build._generate_database(["make"], root, "first")
    build._generate_database(["ninja"], root, "second")
    assert [cmd[-1] for cmd in commands] == ["make", "ninja"]
    assert json.loads(db.read_text())[0]["file"] == rows[1]["file"]
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: None)
    with pytest.raises(ValueError, match="without compilation"):
        build._generate_database(["gmake"], root, "no_changes")
    assert json.loads(db.read_text())[0]["file"] == rows[1]["file"]


def test_compile_db_interpreter_accepts_only_project_scripts(project, monkeypatch):
    root, *_ = project
    build = BuildPreflightService(root / "zscope.yaml")
    script = root / "compile.py"
    script.touch()

    class Started(Exception):
        pass

    def start(*args, **kwargs):
        raise Started

    monkeypatch.setattr(subprocess, "Popen", start)
    for cmd in (
        ["python3", "compile.py"],
        ["sh", "compile.py"],
        ["scons"],
        ["intercept-build"],
        ["meson"],
    ):
        with pytest.raises(Started):
            build.launch("compile_db", command=cmd)
    for cmd in (["bash", "-c", "true"], ["python3", "/etc/passwd"]):
        with pytest.raises(ValueError):
            build.launch("compile_db", command=cmd)


def test_real_make_refreshes_existing_compile_db(project):
    root, db, _, opened, library = project
    if not shutil.which("bear"):
        pytest.skip("requires Bear")
    (root / "Makefile").write_text(
        ".PHONY: capture\ncapture:\n\tclang $(FLAGS) -c server.c -o server.o\n"
    )
    provider = AssistantProvider(library)
    pid = opened["project"]["project_id"]
    for flag in ("-DFIRST", "-DSECOND"):
        started = provider.call_tool(
            "build.run_compile_db",
            {"project_id": pid, "command": ["make", "capture", "FLAGS=" + flag]},
        )
        assert started["state"] == "checking"
        end = time.monotonic() + 30
        build = BuildPreflightService(root / "zscope.yaml")
        while time.monotonic() < end:
            status = build.diagnostics()["compile_db"]
            if status["state"] != "checking":
                break
            time.sleep(0.1)
        assert status["state"] == "ready", status
        rows = json.loads(db.read_bytes())
        assert len(rows) == 1 and flag in rows[0]["arguments"]
    assert "-DFIRST" not in rows[0]["arguments"]


def test_quick_preflight_respects_path_filters_and_sanitizes_make_macros(project):
    root, db, rows, *_ = project
    compiler = rows[0]["arguments"][0]
    (root / "cros").mkdir()
    broken = root / "cros" / "cros_pb.c"
    broken.write_text('#include "simpo_pb.h"\nint pb(void){return 0;}\n')
    good = root / "server.c"
    good.write_text("const char *f(void){return __FILENAME__;}\n")
    db.write_text(
        json.dumps(
            [
                {
                    "directory": str(root),
                    "file": "cros/cros_pb.c",
                    "arguments": [compiler, "-DBROKEN_VARIANT=1", "-c", "cros/cros_pb.c"],
                },
                {
                    "directory": str(root),
                    "file": "server.c",
                    "arguments": [
                        compiler,
                        r"""-D__FILENAME__='\"$notdir""",
                        r"""\$(patsubst""",
                        r"""\"%\",%,server.c))\"'""",
                        "-c",
                        "server.c",
                    ],
                },
            ]
        )
    )
    config = root / "zscope.yaml"
    doc = yaml.safe_load(config.read_text())
    doc["project"]["exclude_paths"] = ["cros"]
    config.write_text(yaml.safe_dump(doc))

    build = BuildPreflightService(config)
    quick = build.quick()
    assert quick["state"] == "ready", quick
    assert quick["parameters_passed"] is True
    assert quick["headers_reachable"] is True
    assert quick["sampled_contexts"] == 1 and quick["total_contexts"] == 1
    assert quick["samples"][0]["file"] == str(good.resolve())
    assert '-D__FILENAME__="server.c"' in quick["samples"][0]["arguments"]

    # When include_paths excludes every TU, quick preflight reports a clear error.
    (root / "empty_scope").mkdir()
    doc["project"]["include_paths"] = ["empty_scope"]
    config.write_text(yaml.safe_dump(doc))
    empty = build.quick()
    assert empty["state"] == "needs_attention"
    assert any("include_paths/exclude_paths" in d.get("reason", "") for d in empty["diagnostics"])


def test_knowledge_db_close_does_not_commit_foreign_batch_transaction(tmp_path):
    """Closing KnowledgeDB from another thread must never commit a half-finished batch delete."""
    import sqlite3
    import threading
    from zscope.retrieval.knowledge_db import KnowledgeDB

    db_path = tmp_path / "knowledge.db"
    db = KnowledgeDB(str(db_path))
    db._conn.execute(
        "INSERT INTO compilation_instances (context_id, command_id, source, manifest) "
        "VALUES ('ctx1', 'cmd1', 'a.c', '{}'), ('ctx2', 'cmd2', 'b.c', '{}')"
    )
    db._conn.commit()

    in_tx = threading.Event()
    allow_exit = threading.Event()
    worker_error: list[BaseException] = []

    def writer() -> None:
        try:
            with db.replace_tu_facts_batch_transaction(native_publication=True):
                db._conn.execute("DELETE FROM compilation_instances WHERE context_id = 'ctx1'")
                in_tx.set()
                allow_exit.wait(timeout=5.0)
                raise RuntimeError("aborted_after_partial_delete")
        except BaseException as exc:
            worker_error.append(exc)

    thread = threading.Thread(target=writer)
    thread.start()
    assert in_tx.wait(timeout=5.0)
    db.close()
    allow_exit.set()
    thread.join(timeout=5.0)
    assert not thread.is_alive()
    assert worker_error

    verify = sqlite3.connect(str(db_path))
    try:
        rows = {r[0] for r in verify.execute("SELECT context_id FROM compilation_instances").fetchall()}
    finally:
        verify.close()
    assert rows == {"ctx1", "ctx2"}


@pytest.mark.parametrize("restricted", [False, True])
def test_deep_preflight_entry_discovery_is_readonly(project, monkeypatch, restricted):
    """Deep preflight entry discovery attaches read-only to KnowledgeDB without spawning indexing."""
    from zscope.retrieval.clang_backend import ClangBackend
    from zscope.retrieval.knowledge_db import KnowledgeDB
    from zscope.retrieval.svf_analyzer import SvfAnalyzer

    root, db_file, _, _, _ = project
    config = root / "zscope.yaml"
    doc = yaml.safe_load(config.read_text())
    doc["indexing"]["backend"] = "unified"
    doc["indexing"]["svf"] = {"scope": "entry"}
    doc["project"].pop("entry_function", None)
    doc["project"]["entry_discovery"] = {"enabled": True, "max_entries": 10}
    if restricted:
        (root / "only").mkdir()
        doc["project"]["entry_discovery"]["search_root"] = "only"
    (root / "server.c").write_text("int server_entry(void) { return read(0, 0, 0); }\n")
    config.write_text(yaml.safe_dump(doc))

    kb_path = root / ".zscope" / "knowledge" / "code_knowledge.db"
    kb = KnowledgeDB(str(kb_path))
    try:
        kb.set_metadata("callback_registrations", '{"edges":["previous"]}')
        kb._conn.execute(
            "INSERT INTO functions (name, file_path, start_line, end_line, signature, is_declaration) "
            "VALUES ('server_entry', 'server.c', 1, 3, 'int server_entry(void)', 0)"
        )
        kb._conn.commit()
    finally:
        kb.close()

    def forbid_initialize(*args, **kwargs):
        raise AssertionError("deep preflight must not trigger ClangBackend.initialize")

    monkeypatch.setattr(ClangBackend, "initialize", forbid_initialize)
    captured_entries: list[list] = []

    def fake_build_bitcode(self, builder, *, groups, scope_entries, project_root, only_sources=None):
        captured_entries.append(list(scope_entries or []))
        builder._manifest = {"attempts": {}, "duplicate_external_symbols": {}}
        return {"default": root / ".zscope_bc" / "merged_default.bc"}

    monkeypatch.setattr(SvfAnalyzer, "_build_bitcode", fake_build_bitcode)
    monkeypatch.setattr(SvfAnalyzer, "_plan_lazy_bitcode", lambda self, **kwargs: None)

    result = BuildPreflightService(config)._deep("balanced")
    assert result["state"] == "ready", result
    assert len(captured_entries) == 1
    assert [row.function_name for row in captured_entries[0]] == ([] if restricted else ["server_entry"])
    kb = KnowledgeDB(str(kb_path))
    try:
        assert kb.get_metadata("callback_registrations") == '{"edges":["previous"]}'
    finally:
        kb.close()


def test_resolve_saved_config_stop_window_uses_project_environment(project):
    """scan.run stop-window resolution must honor ~/.zscope/envs/<project_id>.env."""
    from zscope.config.project_env import configure
    from zscope.orchestration.execution_profile import resolve_saved_config_stop_window

    root, _, _, _, _ = project
    config = root / "zscope.yaml"
    configure(
        config,
        profiles={
            "default": {
                "base_urls": ["https://example.invalid/v1"],
                "models": ["demo-model"],
                "api_key": "demo-secret",
            }
        },
    )
    # Credentials live only in the project env file, not os.environ.
    assert resolve_saved_config_stop_window(config) is None


def test_compile_db_append_merges_targets_and_partial_failure_warns(project, monkeypatch):
    root, db, rows, *_ = project
    build = BuildPreflightService(root / "zscope.yaml")
    row_a = {**rows[0], "output": "lib/a.o"}
    row_b = {**rows[1], "output": "apps/b.o"}
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/bear" if name == "bear" else None)

    def run_a(cmd, **kwargs):
        Path(cmd[2]).write_text(json.dumps([row_a]), encoding="utf-8")

    monkeypatch.setattr(subprocess, "run", run_a)
    res_a = build._generate_database(["make", "build_libs"], root, "step_a")
    assert res_a["total_commands"] == 1 and not res_a["appended"]

    def run_b(cmd, **kwargs):
        Path(cmd[2]).write_text(json.dumps([row_b]), encoding="utf-8")

    monkeypatch.setattr(subprocess, "run", run_b)
    res_b = build._generate_database(["make", "build_programs"], root, "step_b", append=True)
    assert res_b["appended"] is True and res_b["total_commands"] == 2
    saved = json.loads(db.read_text(encoding="utf-8"))
    assert [item["output"] for item in saved] == ["lib/a.o", "apps/b.o"]

    def run_partial_fail(cmd, **kwargs):
        Path(cmd[2]).write_text(json.dumps([row_a, row_b]), encoding="utf-8")
        raise subprocess.CalledProcessError(2, cmd)

    monkeypatch.setattr(subprocess, "run", run_partial_fail)
    with pytest.raises(RuntimeError, match="after compiling 2 commands.*make clean"):
        build._generate_database(["make", "-j12"], root, "step_fail")


def test_append_preserves_original_flags_after_a_direct_build_and_failed_retry(project, monkeypatch):
    root, db, rows, *_ = project
    build = BuildPreflightService(root / "zscope.yaml")
    old = {**rows[0], "arguments": [*rows[0]["arguments"], "-DORIGINAL"]}
    db.write_text(json.dumps([old]), encoding="utf-8")
    prepare_compile_commands(db, [], compile_flags={"strip_flags": ["-DORIGINAL"]})
    assert "-DORIGINAL" not in json.loads(db.read_text())[0]["arguments"]

    def direct_write(argv, **kwargs):
        db.write_text(json.dumps([rows[1]]), encoding="utf-8")
        if argv[-1] == "fail":
            raise subprocess.CalledProcessError(2, argv)

    monkeypatch.setattr(subprocess, "run", direct_write)
    before = db.read_bytes()
    with pytest.raises(subprocess.CalledProcessError):
        build._generate_database(["./build-script", "fail"], root, "failed", append=True)
    assert db.read_bytes() == before
    result = build._generate_database(["./build-script"], root, "direct", append=True)
    assert result["appended"] and result["total_commands"] == 2
    prepare_compile_commands(db, [])
    assert "-DORIGINAL" in json.loads(db.read_text())[0]["arguments"]


def test_compile_db_appends_serialize_capture_and_merge_on_same_target(project, monkeypatch):
    import zscope.orchestration.build_preflight as preflight

    root, db, rows, *_ = project
    build = BuildPreflightService(root / "zscope.yaml")
    first_written = threading.Event()
    second_lock = threading.Event()
    second_started = threading.Event()
    release_first = threading.Event()
    real_lock = preflight._lock
    old = {**rows[0], "file": "original.c"}
    db.write_text(json.dumps([old]), encoding="utf-8")

    def observed_lock(path):
        if threading.current_thread().name.startswith("second-append"):
            second_lock.set()
        return real_lock(path)

    def direct_write(argv, **kwargs):
        if argv[-1] == "first":
            db.write_text(json.dumps([rows[0]]), encoding="utf-8")
            first_written.set()
            assert release_first.wait(5)
        else:
            second_started.set()
            db.write_text(json.dumps([rows[1]]), encoding="utf-8")

    monkeypatch.setattr(preflight, "_lock", observed_lock)
    monkeypatch.setattr(subprocess, "run", direct_write)
    with ThreadPoolExecutor(1) as first_pool, ThreadPoolExecutor(
        1, thread_name_prefix="second-append"
    ) as second_pool:
        first = first_pool.submit(
            build._generate_database, ["./build-script", "first"], root, "first", append=True
        )
        try:
            assert first_written.wait(5)
            second = second_pool.submit(
                build._generate_database, ["./build-script", "second"], root, "second", append=True
            )
            assert second_lock.wait(5)
            assert not second_started.is_set()
        finally:
            release_first.set()
        assert first.result()["total_commands"] == 2
        assert second.result()["total_commands"] == 3
    assert {row["file"] for row in json.loads(db.read_text())} == {
        "original.c", rows[0]["file"], rows[1]["file"],
    }


def test_compile_db_append_matches_relative_and_absolute_output_identity(project, monkeypatch):
    root, db, rows, *_ = project
    build = BuildPreflightService(root / "zscope.yaml")
    source = Path(rows[0]["file"])
    old = {**rows[0], "directory": ".", "file": source.name, "output": "obj/server.o"}
    update = {
        **rows[0], "directory": str(root), "file": str(root / source.name),
        "output": str(root / "obj/server.o"), "arguments": [*rows[0]["arguments"], "-DUPDATE"],
    }
    db.write_text(json.dumps([old]), encoding="utf-8")
    monkeypatch.setattr(
        subprocess, "run", lambda *args, **kwargs: db.write_text(json.dumps([update]))
    )
    assert build._generate_database(["./build-script"], root, "normalize", append=True)[
        "total_commands"
    ] == 1
    assert json.loads(db.read_text()) == [update]


def test_diagnostics_extracts_early_error_excerpts_beyond_log_tail(project):
    root, *_ = project
    build = BuildPreflightService(root / "zscope.yaml")
    build.state.mkdir(parents=True, exist_ok=True)
    log_file = build.state / "compile_db-earlyerr.log"
    filler = "\n".join(f"gcc -c file_{i}.c -o file_{i}.o" for i in range(400))
    log_file.write_text(
        "compiling...\n"
        "mv: cannot stat 'apps/lib/app_libctx.d.tmp': No such file or directory\n"
        "make[1]: *** [Makefile:5138: apps/lib/app_libctx.o] Error 1\n"
        + filler
        + "\nmake[1]: Leaving directory '/tmp/proj'\n",
        encoding="utf-8",
    )
    (build.state / "compile_db.json").write_text(
        json.dumps(
            {
                "state": "needs_attention",
                "kind": "compile_db",
                "run_id": "earlyerr",
                "error": "Build command exited with code 2",
                "log_path": str(log_file),
            }
        ),
        encoding="utf-8",
    )
    diag = build.diagnostics()["compile_db"]
    assert "cannot stat" not in diag["log_tail"]
    excerpts = "\n".join(diag["error_excerpts"])
    assert "cannot stat" in excerpts and "Error 1" in excerpts


def test_error_excerpts_scan_past_eight_mebibytes_with_bounded_context(tmp_path):
    from zscope.orchestration.build_preflight import _extract_log_error_excerpts

    log = tmp_path / "compiler.log"
    log.write_text("x" * (9 * 1024 * 1024) + "\nprelude\n"
                   "fixture.c:1: fatal error: missing header\ntrailing context\n"
                   + "z" * 5000 + "\n")
    assert _extract_log_error_excerpts(log) == [
        "L2: prelude\nL3: fixture.c:1: fatal error: missing header\nL4: trailing context"
    ]
    log.write_text("x" * (64 * 1024 - 8) + " fixture.c:1: fatal error: missing header\n")
    [excerpt] = _extract_log_error_excerpts(log, context_lines=0)
    assert excerpt.startswith("L1: …")
    assert "fatal error: missing header" in excerpt
    assert len(excerpt) <= 404
