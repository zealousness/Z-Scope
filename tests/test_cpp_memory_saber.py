import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from zscope.core.candidates.svf_value_flow import SvfValueFlowCandidateGenerator
from zscope.retrieval.knowledge_db import KnowledgeDB
from zscope.retrieval.svf_runner import SvfRunner
from zscope.retrieval.svf_parser import SvfOutputMapper


@pytest.mark.parametrize(
    ("heading", "kind"),
    [
        ("DoubleFree", "Double Free"),
        ("DOUBLE FREE", "Double Free"),
        ("useafterfree", "Use After Free"),
        ("Use After Free", "Use After Free"),
        ("FreeNotMalloc", "Free Not Malloc"),
        ("free not malloc", "Free Not Malloc"),
    ],
)
def test_saber_warning_spellings(heading, kind):
    raw = f'{heading} : allocation (CallICFGNode: {{ "ln": 4, "fl": "a.c" }})'
    (bug,) = SvfRunner._parse_saber_output(raw)
    assert (bug["type"], bug["raw_warning"], bug["source_line"]) == (kind, raw, 4)


def test_saber_path_survives_database_reopen(tmp_path):
    raw = (
        'NeverFree : source (CallICFGNode: { "ln": 3, "fl": "a.c", "fn": "make" })\n'
        '  Sink (RetICFGNode: { "ln": 19, "fl": "b.c", "fn": "consumer" })'
    )
    (bug,) = SvfRunner._parse_saber_output(raw)
    db = KnowledgeDB(str(tmp_path / "signals.db"))
    try:
        SvfOutputMapper(db).import_saber_bugs([bug])
    finally:
        db.close()
    db = KnowledgeDB(str(tmp_path / "signals.db"))
    try:
        (row,) = db.get_enriched_taint_bugs()
        issue = SvfValueFlowCandidateGenerator().bug_to_issue(row)
        flow = issue["evidence_pack"]["value_flow"]
        assert (flow["source_func"], flow["sink_func"]) == ("make", "consumer")
        assert flow["interprocedural"] and flow["parse_completeness"] == "complete"
        assert [(n["file"], n["line"]) for n in flow["backend_path"]] == [("a.c", 3), ("b.c", 19)]
        assert issue["evidence_pack"]["sink"] == {
            "operation": "consumer",
            "file": "b.c",
            "line": 19,
        }
    finally:
        db.close()


@pytest.mark.parametrize("close", [False, True])
def test_real_saber_file_checker(tmp_path, close):
    saber = os.environ.get("Z_SCOPE_TEST_SABER") or shutil.which("saber")
    compiler = os.environ.get("Z_SCOPE_TEST_BITCODE_CLANG") or shutil.which("clang-18")
    if not compiler or not saber:
        pytest.skip("requires compatible Saber and bitcode Clang")
    source = tmp_path / "files.c"
    source.write_text(
        "#include <stdio.h>\nstatic FILE *open_file(char *path) {\n"
        '    return fopen(path, "r");\n}\nint main(int argc, char **argv) {\n'
        "    FILE *handle = open_file(argv[0]);\n"
        + ("    if (handle) fclose(handle);\n" if close else "")
        + "    return handle == 0;\n}\n"
    )
    bc = tmp_path / "files.bc"
    subprocess.run([compiler, "-g", "-O0", "-emit-llvm", "-c", source, "-o", bc], check=True)
    directory = tmp_path / "saber"
    result = SvfRunner(str(Path(saber).parent), timeout=30).run_saber(bc, directory)
    assert result.success, result.stderr
    assert "fileck" in result.metrics["checkers"]
    reports = [r for r in result.bugs if r["type"] == "fd_leak"]
    assert bool(reports) == (not close), reports
    if reports:
        row = reports[0]
        assert row["parse_completeness"] == "partial"
        assert row["raw_warning"] in (directory / "saber_raw.log").read_text().replace(
            "\x1b[1;33m", ""
        ).replace("\x1b[1;0m", "")
        issue = SvfValueFlowCandidateGenerator().bug_to_issue({**row, "file_path": row["file"]})
        assert (
            issue["cwe"] == "CWE-775"
            and not issue["evidence_pack"]["value_flow"]["interprocedural"]
        )


@pytest.mark.parametrize("twice", [True, False])
def test_real_saber_double_release(tmp_path, twice):
    from cpp_memory_tools import compiler

    saber = os.environ.get("Z_SCOPE_TEST_SABER") or shutil.which("saber")
    if not saber:
        pytest.skip("requires Saber")
    source = tmp_path / "release.c"
    source.write_text(
        "#include <stdlib.h>\nint main(void) {\nvoid *p=malloc(16);\nfree(p);\n"
        + ("free(p);\n" if twice else "")
        + "return 0;\n}"
    )
    bc = tmp_path / "release.bc"
    subprocess.run(
        [
            os.environ.get("Z_SCOPE_TEST_BITCODE_CLANG") or compiler(),
            "-g",
            "-O0",
            "-emit-llvm",
            "-c",
            source,
            "-o",
            bc,
        ],
        check=True,
    )
    folder = tmp_path / "reports"
    result = SvfRunner(str(Path(saber).parent), timeout=30).run_saber(bc, folder)
    assert result.success, result.stderr
    matches = [bug for bug in result.bugs if bug["type"] == "Double Free"]
    assert bool(matches) == twice
    if matches:
        (bug,) = matches
        assert "Double Free" in bug["raw_warning"] and bug["source_line"] == 3
        assert bug["backend_path"][0]["line"] == 3 and bug["parse_completeness"] == "partial"
        from test_single_slot_pool import native_index

        database = tmp_path / "compile_commands.json"
        database.write_text(
            json.dumps(
                [
                    {
                        "directory": str(tmp_path),
                        "file": str(source),
                        "arguments": [compiler(), "-c", str(source)],
                    }
                ]
            )
        )
        backend, index = native_index(tmp_path, source, database)
        try:
            (context,) = index.get_build_contexts(str(source))
            db = backend._db
            mapper = SvfOutputMapper(
                db,
                project_root=tmp_path,
                tu_identities={
                    "tus": [{"source": context["source"], "command_id": context["command_id"]}]
                },
            )
            mapper.import_saber_bugs(matches)
            (row,) = db.get_enriched_taint_bugs()
            assert row["source_func"] == "main" and not row["sink_func"]
            assert row["attribution"] == "exact"
        finally:
            backend.close()
