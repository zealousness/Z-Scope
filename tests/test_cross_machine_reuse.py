"""Tests for cross-machine content fingerprints, validation reuse, DB relocation, and pack/unpack."""

from __future__ import annotations

import os
import shutil
import tarfile
from contextlib import nullcontext
from pathlib import Path

import pytest

from zscope.common.bundle_pack import pack_project, unpack_project
from zscope.orchestration.jobs.fingerprint import compute_input_fingerprint
from zscope.orchestration.validation_store import ValidationKey, ValidationResult, ValidationRun
from zscope.retrieval.knowledge_db import KnowledgeDB


def _write_java_project(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    cfg = root / "zscope.yaml"
    cfg.write_text(
        """config_version: 3
llms:
  default:
    base_urls: ["https://example.invalid/v1"]
    models: ["demo"]
    api_key: "dummy"
project:
  language: java
  id: demo-java
  targets:
    - id: main
scan:
  preset: fast
""",
        encoding="utf-8",
    )
    (root / "src").mkdir(exist_ok=True)
    (root / "src" / "Main.java").write_text("class Main {}\n", encoding="utf-8")
    return cfg


def test_fingerprint_stable_across_move_and_mtime_change(tmp_path: Path) -> None:
    proj_a = tmp_path / "host_a" / "proj"
    cfg_a = _write_java_project(proj_a)
    fp_a = compute_input_fingerprint(cfg_a, scan_depth="fast")

    proj_b = tmp_path / "host_b" / "nested proj"
    shutil.copytree(proj_a, proj_b)
    java_b = proj_b / "src" / "Main.java"
    os.utime(java_b, ns=(java_b.stat().st_atime_ns, java_b.stat().st_mtime_ns + 9_000_000_000))
    fp_b = compute_input_fingerprint(proj_b / "zscope.yaml", scan_depth="fast")
    assert fp_a["sha256"] == fp_b["sha256"]
    assert fp_a["project_root"] != fp_b["project_root"]

    java_b.write_text("class Main { int x; }\n", encoding="utf-8")
    fp_c = compute_input_fingerprint(proj_b / "zscope.yaml", scan_depth="fast")
    assert fp_c["sha256"] != fp_a["sha256"]


def test_validation_run_reuses_by_portable_build_context_id(tmp_path: Path) -> None:
    portable_id = "a" * 64
    other_portable_id = "b" * 64
    (tmp_path / "job1").mkdir(parents=True, exist_ok=True)
    run_a = ValidationRun(
        tmp_path,
        job_id="job1",
        run_id="run1",
        input_revision="rev1",
        fence=lambda: nullcontext(),
        report_progress=lambda _p: None,
    )
    key_a = ValidationKey(
        "uid1", "build_host_a", "ev", "dev", "ctx", "sem", "rev1", "model1"
    )
    issue = {
        "obligation_uid": "uid1",
        "file": "src/a.c",
        "location": "src/a.c:10",
        "function": "f",
        "category": "leak",
        "validation_status": "validated",
        "disposition": "confirmed",
    }
    res_a = ValidationResult(
        key_a,
        issue,
        {"tokens": 1},
        "validated",
        {"portable_build_context_sha256": portable_id},
    )
    run_a.start(resumed=[], total=1)
    run_a.commit([res_a])
    run_a.finish(drained=True)

    run_b = ValidationRun(
        tmp_path,
        job_id="job1",
        run_id="run2",
        input_revision="rev2",
        fence=lambda: nullcontext(),
        report_progress=lambda _p: None,
    )
    found = run_b.previous_results(
        obligation_uids=["uid1"], portable_build_context_ids=[portable_id]
    )
    assert "uid1" in found
    assert found["uid1"][0].key.build_context_id == "build_host_a"
    assert found["uid1"][0].diagnostics["portable_build_context_sha256"] == portable_id
    missed = run_b.previous_results(
        obligation_uids=["uid1"], portable_build_context_ids=[other_portable_id]
    )
    assert missed == {}


def test_knowledge_db_relocate_project_paths(tmp_path: Path) -> None:
    db_path = tmp_path / "code_knowledge.db"
    db = KnowledgeDB(str(db_path))
    try:
        conn = db._conn
        conn.execute(
            "INSERT INTO translation_units(file_path, status) VALUES (?, 'indexed')",
            ("/old/root/src/a.c",),
        )
        conn.execute(
            "INSERT INTO translation_units(file_path, status) VALUES (?, 'indexed')",
            ("/usr/include/stdio.h",),
        )
        conn.commit()
        changed = db.relocate_project_paths(Path("/old/root"), Path("/new/root"))
        assert changed == 1
        paths = {
            row[0]
            for row in conn.execute("SELECT file_path FROM translation_units").fetchall()
        }
        assert paths == {"/new/root/src/a.c", "/usr/include/stdio.h"}
    finally:
        db.close()


def test_pack_and_unpack_roundtrip_and_safety(tmp_path: Path) -> None:
    proj = tmp_path / "proj_a"
    cfg = _write_java_project(proj)
    env_path = proj / ".zscope" / "env"
    env_path.parent.mkdir(parents=True, exist_ok=True)
    env_path.write_text('KEY="secret"\n', encoding="utf-8")
    (proj / ".zscope" / "snapshots").mkdir(parents=True)
    (proj / ".zscope" / "snapshots" / "state.json").write_text('{"ok":true}\n', encoding="utf-8")
    (proj / ".zscope" / "cache" / "bc").mkdir(parents=True)
    (proj / ".zscope" / "cache" / "bc" / "big.bc").write_bytes(b"0" * 128)
    (proj / ".zscope" / "semantics").mkdir(parents=True)
    (proj / ".zscope" / "semantics" / "activity.lock").write_bytes(b"")

    arc_with_secrets = tmp_path / "with.zscope.tar.gz"
    res = pack_project(cfg, arc_with_secrets, include_secrets=True, include_cache=False)
    assert res["has_secrets"] is True

    dest = tmp_path / "proj_b"
    unpacked = unpack_project(arc_with_secrets, dest)
    assert unpacked["has_secrets"] is True
    assert (dest / ".zscope" / "env").is_file()
    assert (dest / ".zscope" / "snapshots" / "state.json").is_file()
    assert not (dest / ".zscope" / "cache" / "bc" / "big.bc").exists()
    assert not (dest / ".zscope" / "semantics" / "activity.lock").exists()

    arc_no_secrets = tmp_path / "no_secrets.zscope.tar.gz"
    pack_project(cfg, arc_no_secrets, include_secrets=False)
    dest2 = tmp_path / "proj_c"
    unpacked2 = unpack_project(arc_no_secrets, dest2)
    assert unpacked2["has_secrets"] is False
    assert not (dest2 / ".zscope" / "env").exists()

    bad = tmp_path / "bad.tar.gz"
    with tarfile.open(bad, "w:gz") as tf:
        info = tarfile.TarInfo(name="../escape.txt")
        info.size = 1
        tf.addfile(info, __import__("io").BytesIO(b"x"))
    with pytest.raises(ValueError):
        unpack_project(bad, tmp_path / "bad_dest")
