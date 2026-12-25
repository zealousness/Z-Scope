"""Tests for portable bundle normalization, relocation, and dual build identity."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from zscope.common.portable import expand_bundle_path, normalize_bundle_path
from zscope.retrieval.portable_identity import (
    LocalContentHashCache,
    infer_origin_root,
    portable_build_context_id,
    portable_executable_identity,
    relocate_compile_commands,
)


def test_bundle_path_normalization_and_escape_guard(monkeypatch, tmp_path: Path) -> None:
    bundle = tmp_path / "bundle"
    tool = bundle / "bin" / "clangd"
    tool.parent.mkdir(parents=True)
    tool.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setenv("Z_SCOPE_BUNDLE_ROOT", str(bundle))
    assert normalize_bundle_path(tool) == "bundle:bin/clangd"
    assert expand_bundle_path("bundle:bin/clangd") == str(tool.resolve())
    outside = tmp_path / "outside"
    outside.write_text("x", encoding="utf-8")
    assert normalize_bundle_path(outside) == str(outside)
    with pytest.raises(ValueError):
        expand_bundle_path("bundle:../outside")


def test_portable_executable_identity_ignores_bundle_location(monkeypatch, tmp_path: Path) -> None:
    bundle_a = tmp_path / "opt" / "zscope-a"
    bundle_b = tmp_path / "srv" / "zscope-b"
    for b in (bundle_a, bundle_b):
        (b / "bin").mkdir(parents=True)
        (b / "lib").mkdir(parents=True)
        (b / "bin" / "idx").write_bytes(b"bin")
        (b / "lib" / "libclang.so").write_bytes(b"lib")
    monkeypatch.setenv("Z_SCOPE_BUNDLE_ROOT", str(bundle_a))
    id_a = portable_executable_identity(
        {
            "path": str(bundle_a / "bin" / "idx"),
            "sha256": "aaa",
            "shared_libraries": {
                str(bundle_a / "lib" / "libclang.so"): "bbb",
                "/lib/x86_64-linux-gnu/libc.so.6": "ccc",
            },
        }
    )
    monkeypatch.setenv("Z_SCOPE_BUNDLE_ROOT", str(bundle_b))
    id_b = portable_executable_identity(
        {
            "path": str(bundle_b / "bin" / "idx"),
            "sha256": "aaa",
            "shared_libraries": {
                str(bundle_b / "lib" / "libclang.so"): "bbb",
                "/usr/lib/x86_64-linux-gnu/libc.so.6": "ccc",
            },
        }
    )
    assert id_a == id_b
    # Real glibc byte difference still invalidates.
    id_c = portable_executable_identity(
        {
            "path": str(bundle_b / "bin" / "idx"),
            "sha256": "aaa",
            "shared_libraries": {
                str(bundle_b / "lib" / "libclang.so"): "bbb",
                "/usr/lib/x86_64-linux-gnu/libc.so.6": "ddd",
            },
        }
    )
    assert id_a != id_c


def test_local_content_hash_cache_detects_edit(tmp_path: Path) -> None:
    src = tmp_path / "a.c"
    src.write_text("int f() { return 1; }\n", encoding="utf-8")
    with LocalContentHashCache(tmp_path) as cache:
        first = cache.digest(src, "a.c", src.stat())
        assert first
        # Touch mtime without modifying content -> identical digest.
        os.utime(src, ns=(src.stat().st_atime_ns, src.stat().st_mtime_ns + 5_000_000_000))
        second = cache.digest(src, "a.c", src.stat())
        assert second == first
        src.write_text("int f() { return 2; }\n", encoding="utf-8")
        third = cache.digest(src, "a.c", src.stat())
        assert third != first


def test_relocate_compile_commands_and_macro_guard(tmp_path: Path) -> None:
    old_root = Path("/old/host/proj")
    new_root = tmp_path / "new proj"
    (new_root / "src").mkdir(parents=True)
    (new_root / "inc").mkdir()
    src_file = new_root / "src" / "main.c"
    src_file.write_text("int main(void){return 0;}\n", encoding="utf-8")
    rsp_file = new_root / "flags.rsp"
    rsp_file.write_text(f"-I{old_root}/inc\n", encoding="utf-8")
    cdb = new_root / "compile_commands.json"
    rows = [
        {
            "directory": str(old_root),
            "file": str(old_root / "src" / "main.c"),
            "arguments": [
                "clang",
                f"-I{old_root}/inc",
                "-isystem",
                "/usr/include",
                f"@{old_root}/flags.rsp",
                "-c",
                str(old_root / "src" / "main.c"),
            ],
        },
        {
            "directory": str(old_root),
            "file": str(old_root / "src" / "main.c"),
            "arguments": [
                "clang",
                f'-DROOT="{old_root}"',
                "-c",
                str(old_root / "src" / "main.c"),
            ],
        },
    ]
    cdb.write_text(json.dumps(rows), encoding="utf-8")
    assert infer_origin_root(rows, new_root) == old_root
    relocated, report = relocate_compile_commands(cdb, new_root, origin_root=old_root)
    assert report["relocated"] is True
    assert report["non_portable_entries"] == 1
    assert "macro_embeds_origin_root" in report["reasons"]
    assert relocated != cdb
    parsed = json.loads(relocated.read_text(encoding="utf-8"))
    assert parsed[0]["directory"] == str(new_root.resolve())
    assert f"-I{new_root.resolve()}/inc" in parsed[0]["arguments"]
    assert "/usr/include" in parsed[0]["arguments"]
    # Macro value is never rewritten.
    assert f'-DROOT="{old_root}"' in parsed[1]["arguments"]
    # Original DB untouched.
    assert str(old_root) in cdb.read_text(encoding="utf-8")


def test_portable_build_context_id_matches_across_roots(monkeypatch, tmp_path: Path) -> None:
    bundle_a = tmp_path / "b1"
    bundle_b = tmp_path / "b2"
    proj_a = tmp_path / "p1"
    proj_b = tmp_path / "p2"
    for b in (bundle_a, bundle_b):
        (b / "bin").mkdir(parents=True)
    for p in (proj_a, proj_b):
        (p / "src").mkdir(parents=True)
        (p / "src" / "a.c").write_text("int a;\n", encoding="utf-8")

    monkeypatch.setenv("Z_SCOPE_BUNDLE_ROOT", str(bundle_a))
    ctx_a = {
        "dependencies_complete": True,
        "command": {
            "directory": str(proj_a),
            "source": str(proj_a / "src" / "a.c"),
            "arguments": ["clang", f"-I{proj_a}/src", "-c", str(proj_a / "src" / "a.c")],
            "response_files": {},
            "environment": {},
        },
        "tool": {"path": str(bundle_a / "bin" / "clang"), "sha256": "t1"},
        "dependencies": {str(proj_a / "src" / "a.c"): "s1", "/usr/include/stdio.h": "h1"},
        "target": {"target.triple": "x86_64-linux-gnu"},
        "link_target": None,
    }
    pid_a = portable_build_context_id(ctx_a, proj_a)
    assert len(pid_a) == 64

    monkeypatch.setenv("Z_SCOPE_BUNDLE_ROOT", str(bundle_b))
    ctx_b = {
        **ctx_a,
        "command": {
            "directory": str(proj_b),
            "source": str(proj_b / "src" / "a.c"),
            "arguments": ["clang", f"-I{proj_b}/src", "-c", str(proj_b / "src" / "a.c")],
            "response_files": {},
            "environment": {},
        },
        "tool": {"path": str(bundle_b / "bin" / "clang"), "sha256": "t1"},
        "dependencies": {str(proj_b / "src" / "a.c"): "s1", "/usr/include/stdio.h": "h1"},
    }
    assert portable_build_context_id(ctx_b, proj_b) == pid_a

    # Macro embedding absolute root -> fail-closed empty string.
    ctx_macro = {
        **ctx_b,
        "command": {
            **ctx_b["command"],
            "arguments": ["clang", f"-DROOT={proj_b}", "-c", str(proj_b / "src" / "a.c")],
        },
    }
    assert portable_build_context_id(ctx_macro, proj_b) == ""

    # Header change -> different portable ID.
    ctx_hdr = {
        **ctx_b,
        "dependencies": {str(proj_b / "src" / "a.c"): "s1", "/usr/include/stdio.h": "h2"},
    }
    assert portable_build_context_id(ctx_hdr, proj_b) != pid_a
