"""Tests for unified .zscope/ layout, auto-migration, and machine state home."""

from __future__ import annotations

import stat
from pathlib import Path

from zscope.common.layout import (
    compile_commands_dir,
    config_scope_id,
    ensure_project_state_dir,
    env_file,
    preflight_dir,
    state_home,
)
from zscope.common.layout_migrate import migrate_legacy_layout
from zscope.config import project_env


def test_ensure_project_state_dir_creates_gitignore_without_overwriting(tmp_path: Path) -> None:
    state = ensure_project_state_dir(tmp_path)
    gitignore = state / ".gitignore"
    assert gitignore.is_file()
    content = gitignore.read_text(encoding="utf-8")
    assert "*" in content and "!agents/" in content
    gitignore.write_text("# custom\n", encoding="utf-8")
    ensure_project_state_dir(tmp_path)
    assert gitignore.read_text(encoding="utf-8") == "# custom\n"


def test_state_home_respects_env(monkeypatch, tmp_path: Path) -> None:
    target = tmp_path / "machine-state"
    monkeypatch.setenv("Z_SCOPE_STATE_HOME", str(target))
    assert state_home() == target.resolve()


def test_migrate_legacy_layout_moves_all_dirs_and_env(monkeypatch, tmp_path: Path) -> None:
    fake_home = tmp_path / "fake-home"
    monkeypatch.setenv("Z_SCOPE_STATE_HOME", str(fake_home))
    proj = tmp_path / "proj"
    proj.mkdir()
    cfg = proj / "zscope.yaml"
    cfg.write_text("config_version: 3\n", encoding="utf-8")
    sem = proj / "zscope.semantics.yaml"
    sem.write_text(
        "discovery_receipt:\n  evidence_ref: .zscope_snapshots/semantics/discovery-abc.json\n",
        encoding="utf-8",
    )
    build = proj / "build"
    build.mkdir()
    cdb = build / "compile_commands.json"
    cdb.write_text("[]\n", encoding="utf-8")

    # Populate legacy directories.
    (proj / ".zscope_snapshots" / "semantics").mkdir(parents=True)
    (proj / ".zscope_snapshots" / "semantics" / "discovery-abc.json").write_text("{}", encoding="utf-8")
    (proj / ".zscope_snapshots" / "snap.json").write_text("{}", encoding="utf-8")
    (proj / ".zscope_knowledge").mkdir()
    (proj / ".zscope_knowledge" / "code_knowledge.db").write_bytes(b"db")
    (proj / ".zscope_jobs").mkdir()
    (proj / ".zscope_jobs" / "jobs.db").write_bytes(b"jobs")
    (proj / ".zscope_acceptance").mkdir()
    (proj / ".zscope_acceptance" / "dispositions.sqlite3").write_bytes(b"acc")
    (proj / ".zscope_conversations").mkdir()
    (proj / ".zscope_bc").mkdir()
    (proj / ".zscope_svf_cache").mkdir()
    (proj / ".zscope_svf_net").mkdir()
    (proj / ".zscope_joern").mkdir()
    (proj / ".zscope-link-targets").mkdir()
    (build / ".zscope-compile-commands" / "original").mkdir(parents=True)
    (build / ".zscope-compile-commands" / "original" / "a.json").write_text("[]", encoding="utf-8")

    old_env = project_env.legacy_env_path(cfg)
    old_env.parent.mkdir(parents=True, exist_ok=True)
    old_env.write_text('API_KEY="secret"\n', encoding="utf-8")

    result = migrate_legacy_layout(
        proj, config_path=cfg, compile_commands_path=cdb, semantics_yaml=sem
    )
    assert result["migrated"] is True
    assert (proj / ".zscope" / "semantics" / "discovery-abc.json").is_file()
    assert (proj / ".zscope" / "snapshots" / "snap.json").is_file()
    assert (proj / ".zscope" / "knowledge" / "code_knowledge.db").read_bytes() == b"db"
    assert (proj / ".zscope" / "jobs" / "jobs.db").read_bytes() == b"jobs"
    assert (proj / ".zscope" / "acceptance" / "dispositions.sqlite3").read_bytes() == b"acc"
    assert (proj / ".zscope" / "conversations").is_dir()
    assert (proj / ".zscope" / "cache" / "bc").is_dir()
    assert (proj / ".zscope" / "cache" / "svf" / "saber").is_dir()
    assert (proj / ".zscope" / "cache" / "svf" / "group_net").is_dir()
    assert (proj / ".zscope" / "cache" / "joern").is_dir()
    assert (proj / ".zscope" / "link-targets").is_dir()
    assert (compile_commands_dir(cdb, proj) / "original" / "a.json").is_file()
    assert not (proj / ".zscope_snapshots").exists()
    assert not (proj / ".zscope_knowledge").exists()
    assert not (proj / ".zscope_jobs").exists()
    assert not (build / ".zscope-compile-commands").exists()

    migrated_env = env_file(proj)
    assert migrated_env.is_file()
    assert stat.S_IMODE(migrated_env.stat().st_mode) == 0o600
    assert ".zscope/semantics/discovery-abc.json" in sem.read_text(encoding="utf-8")

    # Idempotent second run.
    second = migrate_legacy_layout(
        proj, config_path=cfg, compile_commands_path=cdb, semantics_yaml=sem
    )
    assert second["migrated"] is False


def test_project_env_and_scope_ids_are_relocatable(monkeypatch, tmp_path: Path) -> None:
    proj_a = tmp_path / "dir_a"
    proj_b = tmp_path / "dir_b"
    proj_a.mkdir()
    proj_b.mkdir()
    cfg_a = proj_a / "zscope.yaml"
    cfg_b = proj_b / "zscope.yaml"
    assert config_scope_id(cfg_a) == config_scope_id(cfg_b)
    assert preflight_dir(proj_a, cfg_a).name == preflight_dir(proj_b, cfg_b).name

    monkeypatch.setenv("Z_SCOPE_STATE_HOME", str(tmp_path / "home"))
    assert project_env.env_path(cfg_a) == proj_a / ".zscope" / "env"
    project_env._publish(project_env.env_path(cfg_a), {"MY_KEY": "val"})
    assert project_env.project_environment(cfg_a)["MY_KEY"] == "val"


def test_compile_commands_dir_matches_with_or_without_project_root_at_db_parent(
    tmp_path: Path,
) -> None:
    proj = tmp_path / "batch project"
    proj.mkdir()
    cdb = proj / "compile_commands.json"
    cdb.write_text("[]\n", encoding="utf-8")
    assert compile_commands_dir(cdb, None) == compile_commands_dir(cdb, proj)
    # Moving the directory keeps the DB ID stable even without zscope.yaml.
    other = tmp_path / "moved project"
    other.mkdir()
    cdb_other = other / "compile_commands.json"
    cdb_other.write_text("[]\n", encoding="utf-8")
    assert compile_commands_dir(cdb, None).name == compile_commands_dir(cdb_other, None).name

