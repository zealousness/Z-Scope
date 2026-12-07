import json
from pathlib import Path
import shutil
import subprocess
import time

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
