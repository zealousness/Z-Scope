import json
import os
import subprocess
import hashlib
import shutil
from collections import Counter
from pathlib import Path

import pytest

from zscope.retrieval import bitcode_compile

from zscope.retrieval.bitcode_scope import (
    BitcodeScopeConfig,
    BitcodeScopePlan,
    BitcodeSymbols,
    EntryBitcodeCluster,
    ExclusivePoolClassifier,
)
import zscope.retrieval.build_llvm as build_llvm_module
from zscope.retrieval.build_llvm import BitcodeBuilder
from zscope.retrieval.indexing_identity import file_digest


def test_portable_resource_forwarder_requires_an_actual_dependency(tmp_path, monkeypatch):
    resource = tmp_path / "portable" / "lib" / "clang" / "18"
    include = resource / "include"
    include.mkdir(parents=True)
    forwarding = include / "stdint.h"
    forwarding.write_text("#if __has_include_next(<stdint.h>)\n#include_next <stdint.h>\n#endif\n")
    system_headers = tmp_path / "sysroot"
    system_headers.mkdir()
    target = system_headers / "stdint.h"
    target.write_text("typedef unsigned char uint8_t;\n")
    monkeypatch.setattr(
        bitcode_compile.subprocess, "run",
        lambda args, **kwargs: subprocess.CompletedProcess(args, 0, str(resource) + "\n", ""),
    )
    validator = bitcode_compile.BitcodeInputValidator([])
    header_only = {str(forwarding): file_digest(forwarding)}
    dependencies = {**header_only, str(target): file_digest(target)}

    assert validator.forwarding_probes_current(dependencies, [include, system_headers], "clang", {})
    assert not validator.forwarding_probes_current(header_only, [include, system_headers], "clang", {})
    assert not validator.forwarding_probes_current(dependencies, [system_headers, include], "clang", {})
    include.chmod(0o777)
    assert not validator.forwarding_probes_current(dependencies, [include, system_headers], "clang", {})


def test_compiled_dependency_receipt_rejects_rewrite_with_restored_mtime(tmp_path):
    header = tmp_path / "shared.h"
    header.write_text("int previous;\n")
    before = header.stat()
    started = bitcode_compile.time.time_ns()
    validator = bitcode_compile.BitcodeInputValidator([])
    digest = validator.compiled_dependency_digest(header, started)
    assert digest == file_digest(header)
    assert validator.compiled_dependency_digest(header, started) == digest
    assert validator.stats["compiled_dependency_computations"] == 1
    bitcode_compile.time.sleep(0.01)
    header.write_text("int changed;\n")
    os.utime(header, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert validator.compiled_dependency_digest(header, started) is None


def test_portable_multiline_resource_forwarder_requires_positive_target(tmp_path, monkeypatch):
    resource = tmp_path / "resource"
    include = resource / "include"
    include.mkdir(parents=True)
    system = tmp_path / "system"
    system.mkdir()
    header = include / "float.h"
    header.write_text(
        "#if __STDC_HOSTED__ && " + chr(92) + "\n"
        "    __has_include_next(<float.h>)\n#include_next <float.h>\n#endif\n"
    )
    monkeypatch.setattr(bitcode_compile.BitcodeInputValidator, "resource_directory",
                        lambda self, compiler, environment: str(resource))
    validator = bitcode_compile.BitcodeInputValidator([])
    dependencies = {str(header): file_digest(header)}
    assert not validator.forwarding_probes_current(dependencies, [include, system], "clang", {})
    target = system / "float.h"
    target.write_text("#define FLT_MAX 1.0F\n")
    dependencies[str(target)] = file_digest(target)
    assert validator.forwarding_probes_current(dependencies, [include, system], "clang", {})


def test_bitcode_reuses_native_probes_with_an_exact_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from zscope.retrieval.clang_backend import ClangBackend

    executable = os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER")
    llvm_link = Path("/usr/lib/llvm-18/bin/llvm-link")
    clang = llvm_link.with_name("clang")
    if not executable or not llvm_link.is_file() or not clang.is_file():
        pytest.skip("requires the native indexer and system LLVM 18")
    root = tmp_path / "project"
    root.mkdir()
    source = root / "unit.c"
    source.write_text(
        "#define EXACT_HAS_INCLUDE __has_include\n"
        "#if EXACT_HAS_INCLUDE(<optional.lookup>)\n#endif\n"
        "int unit(void) { return 0; }\n"
    )
    resource = subprocess.check_output([clang, "-print-resource-dir"], text=True).strip()
    cdb = root / "compile_commands.json"
    cdb.write_text(json.dumps([{
        "directory": str(root),
        "file": str(source),
        "arguments": [
            str(clang), "-g", "-O0", "-Wno-implicit-function-declaration",
            "-resource-dir", resource, "-I", str(root),
            "-c", str(source),
        ],
    }]))
    backend = ClangBackend(frontend="batch", clang_indexer_path=executable)
    try:
        assert backend.initialize(str(root), compile_commands_path=str(cdb))
        # Compile with exactly the preprocessing arguments exercised by Clang Batch.
        monkeypatch.setattr(BitcodeBuilder, "_inject_flags", staticmethod(lambda args: list(args)))
        builder = BitcodeBuilder(root, cdb, tmp_path / "bitcode", llvm_link_path=str(llvm_link))
        assert builder.build(knowledge_db=backend.db)
        entry = builder._bitcode_entry(next(iter(builder._bc_to_src)))
        assert entry["dependencies_complete"]
        assert any(query["name"] == "optional.lookup" for query in entry["include_probes"]["queries"])
        assert entry["symbol_summary"]["external_defined"] == ["unit"]
        assert builder.build(knowledge_db=backend.db)
        assert next(iter(builder._manifest["attempts"].values()))["status"] == "reused"
    finally:
        backend.close()


@pytest.mark.parametrize("directory_race", [False, True])
def test_bitcode_records_a_fresh_native_probe_for_the_effective_command(
    tmp_path, monkeypatch, directory_race,
):
    from zscope.retrieval.clang_batch import find_indexer

    executable = os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER", "")
    clang = Path("/usr/lib/llvm-18/bin/clang")
    if not clang.is_file() or not executable or not find_indexer(executable):
        pytest.skip("requires the v3 native indexer and system LLVM 18")
    monkeypatch.setenv("PATH", str(Path(executable).parent) + os.pathsep + os.environ["PATH"])
    source_root = tmp_path / "project"
    source_root.mkdir()
    source = source_root / "unit.c"
    source.write_text("#include <stdatomic.h>\nint unit(void) { return 0; }\n")
    later_root = tmp_path / "later"
    later_root.mkdir()
    resource = subprocess.check_output([clang, "-print-resource-dir"], text=True).strip()
    cdb = tmp_path / "compile_commands.json"
    cdb.write_text(json.dumps([{
        "file": str(source), "directory": str(source_root),
        "arguments": [str(clang), "-O2", "-nostdinc", "-isystem",
                      str(Path(resource) / "include"), "-isystem", str(later_root), "-c", str(source)],
    }]))
    if directory_race:
        run_process = bitcode_compile.run_process

        def change_search_membership(*args, **kwargs):
            result = run_process(*args, **kwargs)
            if kwargs["label"].startswith("bitcode-native-probes:"):
                target = later_root / "stdatomic.h"
                target.write_text("/* temporary shadow header */\n")
                target.unlink()
            return result

        monkeypatch.setattr(bitcode_compile, "run_process", change_search_membership)
    builder = BitcodeBuilder(source_root, cdb, tmp_path / "bitcode",
                             llvm_link_path=str(clang.with_name("llvm-link")))
    assert builder.build()
    entry = builder._bitcode_entry(next(iter(builder._bc_to_src)))
    if directory_race:
        assert not entry["dependencies_complete"]
        assert "native_probe_origin" not in entry
        return
    assert entry["native_probe_origin"] == "effective_bitcode_command"
    assert any(row["name"] == "stdatomic.h" and not row["found"]
               for row in entry["include_probes"]["queries"])
    assert builder.build()
    assert next(iter(builder._manifest["attempts"].values()))["status"] == "reused"


@pytest.mark.parametrize("project_probe", [False, True])
def test_bitcode_forwarding_headers_require_proven_positive_lookups(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, project_probe: bool
) -> None:
    llvm_link = Path("/usr/lib/llvm-18/bin/llvm-link")
    clang = llvm_link.with_name("clang")
    if not llvm_link.is_file() or not clang.is_file():
        pytest.skip("requires system LLVM 18")
    out = tmp_path / "bitcode"
    out.mkdir()
    source = tmp_path / "unit.c"
    header = tmp_path / "project.h"
    header.write_text(
        "#define EXACT_HAS_INCLUDE __has_include\n"
        "#if EXACT_HAS_INCLUDE(<optional.lookup>)\n#endif\n"
    )
    source.write_text(
        "#include <stdint.h>\n#include <limits.h>\n"
        + ('#include "project.h"\n' if project_probe else "")
        + "int unit(void) { return INT_MAX > sizeof(uint8_t); }\n"
    )
    row = {
        "directory": str(tmp_path),
        "file": str(source),
        "arguments": [str(clang), "-O2", "-I", str(tmp_path), "-c", str(source)],
    }
    builder = BitcodeBuilder(tmp_path, tmp_path / "compile_commands.json", out, llvm_link_path=str(llvm_link))
    # Even a possible native receipt must stay out of a rewritten -O2 command.
    monkeypatch.setattr(
        bitcode_compile,
        "_matching_native_probes",
        lambda *args, **kwargs: pytest.fail("attempted to reuse a changed preprocessing command"),
    )
    builder._compile_tu(row, 0)
    assert not builder.failed_tus
    path = next(iter(builder._bc_to_src))
    entry = builder._bitcode_entry(path)
    assert entry["dependencies_complete"] is not project_probe
    assert any(dependency.endswith("/include/stdint.h") for dependency in entry["dependencies"])
    builder._input_validator = bitcode_compile.BitcodeInputValidator([out])
    builder._compile_tu(row, 0)
    attempt = next(iter(builder._manifest["attempts"].values()))
    assert attempt["status"] == ("compiled" if project_probe else "reused")


def _write_compile_commands(tmp_path: Path) -> tuple[Path, Path]:
    source_root = tmp_path / "project"
    source_root.mkdir()
    (source_root / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    compile_commands = tmp_path / "compile_commands.json"
    compile_commands.write_text(
        json.dumps(
            [
                {
                    "directory": str(source_root),
                    "command": "cc -c main.c",
                    "file": "main.c",
                }
            ]
        ),
        encoding="utf-8",
    )
    return source_root, compile_commands


def _write_multi_compile_commands(tmp_path: Path, count: int) -> tuple[Path, Path]:
    source_root = tmp_path / "project"
    source_root.mkdir()
    commands = []
    for idx in range(count):
        source = source_root / f"file_{idx}.c"
        source.write_text(f"int f_{idx}(void) {{ return {idx}; }}\n", encoding="utf-8")
        commands.append(
            {
                "directory": str(source_root),
                "command": f"cc -c {source.name}",
                "file": source.name,
            }
        )
    compile_commands = tmp_path / "compile_commands.json"
    compile_commands.write_text(json.dumps(commands), encoding="utf-8")
    return source_root, compile_commands


def _write_exclusive_pool_compile_commands(tmp_path: Path) -> tuple[Path, Path]:
    source_root = tmp_path / "project"
    normal_dir = source_root / "src" / "pool" / "normal"
    compat_dir = source_root / "src" / "pool" / "compat"
    normal_dir.mkdir(parents=True)
    compat_dir.mkdir(parents=True)
    (normal_dir / "A.c").write_text("int A(void) { return 1; }\n", encoding="utf-8")
    (compat_dir / "A.c").write_text("int A(void) { return 2; }\n", encoding="utf-8")
    compile_commands = tmp_path / "compile_commands.json"
    compile_commands.write_text(
        json.dumps(
            [
                {
                    "directory": str(source_root),
                    "command": "cc -c src/pool/normal/A.c",
                    "file": "src/pool/normal/A.c",
                },
                {
                    "directory": str(source_root),
                    "command": "cc -c src/pool/compat/A.c",
                    "file": "src/pool/compat/A.c",
                },
            ]
        ),
        encoding="utf-8",
    )
    return source_root, compile_commands


def _install_measured_tools(monkeypatch, fake_run):
    from zscope.retrieval.indexing_runtime import MeasuredProcess

    def measured(command, **kwargs):
        try:
            result = fake_run(command, **kwargs)
        except subprocess.CalledProcessError as error:
            return MeasuredProcess(error.returncode, "", error.stderr or "", {})
        if "-MF" in command:
            cwd = Path(kwargs["cwd"])
            source = next(Path(arg) for arg in command if str(arg).endswith(".c"))
            source = source if source.is_absolute() else cwd / source
            escaped = source.as_posix().replace(":", r"\:").replace(" ", r"\ ")
            Path(command[command.index("-MF") + 1]).write_text(
                "object: " + escaped + "\n", encoding="utf-8"
            )
            result.stderr += (
                "\n#include <...> search starts here:\n " + str(cwd) + "\nEnd of search list.\n"
            )
        return MeasuredProcess(result.returncode, result.stdout, result.stderr, {})

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr("zscope.retrieval.build_llvm.matching_clang", lambda *args, **kw: "clang")
    # This fixture models only build/link actions. Real argument preflight is
    # exercised separately, without routing --version into the fake linker.
    monkeypatch.setattr("zscope.retrieval.compile_preflight.discover_tools", lambda **kw: [])
    monkeypatch.setattr("zscope.retrieval.build_llvm.run_process", measured)
    monkeypatch.setattr("zscope.retrieval.bitcode_compile.run_process", measured)
    monkeypatch.setenv("Z_SCOPE_BITCODE_MEMORY_MB", "256")


def _fake_bitcode_tools(monkeypatch, calls: list[str]) -> None:
    original_which = shutil.which

    def fake_run(cmd, *args, **kwargs):
        # Linux validates loader provenance even when compilation is cached.
        # These assertions count build actions, not read-only identity probes.
        if Path(cmd[0]).name != "ldd":
            calls.append(Path(cmd[0]).name)
        if Path(cmd[0]).name == "clang":
            out_path = Path(cmd[cmd.index("-o") + 1])
            cwd = Path(kwargs.get("cwd") or ".")
            source_text = ""
            for arg in cmd:
                candidate = Path(str(arg))
                if candidate.suffix.lower() not in {".c", ".cc", ".cpp", ".cxx"}:
                    continue
                candidate_path = candidate if candidate.is_absolute() else cwd / candidate
                if candidate_path.exists():
                    source_text = candidate_path.read_text(encoding="utf-8")
                    break
            digest = hashlib.sha256(source_text.encode("utf-8")).hexdigest()
            out_path.write_text(f"object {digest}\n", encoding="utf-8")
        elif Path(cmd[0]).name == "get-bc":
            object_text = Path(cmd[1]).read_text(encoding="utf-8")
            Path(str(cmd[1]) + ".bc").write_text(f"bitcode {object_text}", encoding="utf-8")
        elif Path(cmd[0]).name == "llvm-link":
            out_path = Path(cmd[cmd.index("-o") + 1])
            out_path.write_text("merged\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    _install_measured_tools(monkeypatch, fake_run)
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name, **kw: "llvm-nm" if name == "llvm-nm" else original_which(name, **kw),
    )


def _fake_exclusive_pool_tools(monkeypatch, calls: list[str]) -> None:
    original_which = shutil.which

    def fake_run(cmd, *args, **kwargs):
        tool = Path(cmd[0]).name
        if tool in {"clang", "get-bc", "llvm-link"}:
            calls.append(tool)
        if tool == "clang":
            out_path = Path(cmd[cmd.index("-o") + 1])
            cwd = Path(kwargs.get("cwd") or ".")
            source_path = next(
                (
                    (Path(arg) if Path(arg).is_absolute() else cwd / Path(arg))
                    for arg in cmd
                    if Path(str(arg)).suffix.lower() == ".c"
                ),
                None,
            )
            source_text = str(source_path or "")
            out_path.write_text(f"object {source_text}\n", encoding="utf-8")
        elif tool == "get-bc":
            object_text = Path(cmd[1]).read_text(encoding="utf-8")
            Path(str(cmd[1]) + ".bc").write_text(f"bitcode {object_text}", encoding="utf-8")
        elif tool == "llvm-nm":
            bc_text = Path(cmd[-1]).read_text(encoding="utf-8")
            if "--undefined-only" in cmd:
                stdout = ""
            elif "normal" in bc_text or "compat" in bc_text:
                stdout = "T A\n"
            else:
                stdout = ""
            return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")
        elif tool == "llvm-link":
            out_path = Path(cmd[cmd.index("-o") + 1])
            inputs = [Path(arg) for arg in cmd[cmd.index("-o") + 2 :]]
            input_text = "\n".join(path.read_text(encoding="utf-8") for path in inputs)
            if "normal" in input_text and "compat" in input_text:
                raise subprocess.CalledProcessError(
                    1,
                    cmd,
                    stderr="error: Linking globals named 'A': symbol multiply defined!",
                )
            out_path.write_text("merged\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    _install_measured_tools(monkeypatch, fake_run)
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name, **kwargs: (
            name if Path(str(name)).name == "llvm-nm" else original_which(name, **kwargs)
        ),
    )


def _build_once(source_root: Path, compile_commands: Path, output_dir: Path, timeout: int = 1800):
    builder = BitcodeBuilder(
        source_root=source_root,
        compile_commands_path=compile_commands,
        output_dir=output_dir,
        gclang_path="gclang",
        get_bc_path="get-bc",
        llvm_link_path="llvm-link",
        timeout=timeout,
    )
    return builder.build()


def test_sanitize_rewrites_make_filename_define_from_shell_command() -> None:
    command = (
        r"""cc -D__FILENAME__='\"$notdir \$(patsubst \"%\",%,<SOURCE>))\"' """
        r"""-DKEEP=1 -c src/main.c"""
    )

    args = BitcodeBuilder._split_command(command)
    cleaned = BitcodeBuilder._sanitize_args(args, "main.c")

    assert "-DKEEP=1" in cleaned
    assert '-D__FILENAME__="main.c"' in cleaned
    assert not any("patsubst" in arg for arg in cleaned)


def test_bitcode_build_reuses_unchanged_tu_and_merged_bitcode(
    tmp_path: Path,
    monkeypatch,
) -> None:
    source_root, compile_commands = _write_compile_commands(tmp_path)
    output_dir = tmp_path / ".zscope_bc"
    calls: list[str] = []
    _fake_bitcode_tools(monkeypatch, calls)

    first = _build_once(source_root, compile_commands, output_dir)
    assert first["default"].exists()
    assert calls == ["clang", "llvm-nm", "llvm-link"]

    calls.clear()
    second = _build_once(source_root, compile_commands, output_dir)

    assert second == first
    assert calls == []

    original_identity = build_llvm_module.executable_identity

    def changed_nm(command):
        if command == "llvm-nm":
            return {"path": command, "sha256": "updated-tool"}
        return original_identity(command)

    monkeypatch.setattr(build_llvm_module, "executable_identity", changed_nm)
    assert _build_once(source_root, compile_commands, output_dir) == first
    assert calls == ["llvm-nm"]


def test_bitcode_build_reuses_outputs_when_only_timeout_changes(
    tmp_path: Path, monkeypatch
) -> None:
    source_root, compile_commands = _write_compile_commands(tmp_path)
    output_dir = tmp_path / ".zscope_bc"
    calls: list[str] = []
    _fake_bitcode_tools(monkeypatch, calls)

    _build_once(source_root, compile_commands, output_dir, timeout=7)
    calls.clear()
    _build_once(source_root, compile_commands, output_dir, timeout=99)

    assert calls == []


def test_svf_extapi_change_preserves_compilation_and_link_caches(tmp_path, monkeypatch):
    source_root, compile_commands = _write_compile_commands(tmp_path)
    output_dir = tmp_path / ".zscope_bc"
    calls: list[str] = []
    _fake_bitcode_tools(monkeypatch, calls)
    monkeypatch.setenv("SVF_EXTAPI", "/first/extapi.bc")
    first = _build_once(source_root, compile_commands, output_dir)
    calls.clear()
    monkeypatch.setenv("SVF_EXTAPI", "/second/extapi.bc")
    assert _build_once(source_root, compile_commands, output_dir) == first
    assert calls == []


def test_bitcode_build_rebuilds_when_source_changes(tmp_path: Path, monkeypatch) -> None:
    source_root, compile_commands = _write_compile_commands(tmp_path)
    output_dir = tmp_path / ".zscope_bc"
    calls: list[str] = []
    _fake_bitcode_tools(monkeypatch, calls)

    _build_once(source_root, compile_commands, output_dir)
    calls.clear()
    (source_root / "main.c").write_text("int main(void) { return 1; }\n", encoding="utf-8")
    _build_once(source_root, compile_commands, output_dir)

    assert calls == ["clang", "llvm-nm", "llvm-link"]


def test_link_rebuilds_without_content_manifest_despite_previous_scope_plan(
    tmp_path: Path,
    monkeypatch,
) -> None:
    source_root, compile_commands = _write_compile_commands(tmp_path)
    output_dir = tmp_path / ".zscope_bc"
    output_dir.mkdir()
    bc_path = output_dir / "tu_0_main.o.bc"
    merged_path = output_dir / "merged_default.bc"
    bc_path.write_text("bitcode\n", encoding="utf-8")
    merged_path.write_text("merged\n", encoding="utf-8")
    calls: list[str] = []
    _fake_bitcode_tools(monkeypatch, calls)

    builder = BitcodeBuilder(
        source_root=source_root,
        compile_commands_path=compile_commands,
        output_dir=output_dir,
        gclang_path="gclang",
        get_bc_path="get-bc",
        llvm_link_path="llvm-link",
    )

    result = builder._link_all(
        [bc_path],
        "default",
        previous_selected_bcs={str(bc_path.resolve())},
    )

    assert result is not None and result.exists() and result != merged_path
    assert calls == ["llvm-link"]
    assert builder.reused_linked_groups == set()


def test_bitcode_build_compiles_multiple_tus_before_single_link(
    tmp_path: Path, monkeypatch
) -> None:
    source_root, compile_commands = _write_multi_compile_commands(tmp_path, 6)
    output_dir = tmp_path / ".zscope_bc"
    calls: list[str] = []
    _fake_bitcode_tools(monkeypatch, calls)

    result = _build_once(source_root, compile_commands, output_dir)

    assert result["default"].exists()
    assert Counter(call for call in calls if call != "llvm-nm") == Counter(
        {"clang": 6, "llvm-link": 1}
    )
    assert BitcodeBuilder._build_worker_count(100) <= 8


def test_saber_group_uses_old_style_entry_scope_variants(
    tmp_path: Path,
    monkeypatch,
) -> None:
    source_root, compile_commands = _write_multi_compile_commands(tmp_path, 2)
    output_dir = tmp_path / ".zscope_bc"
    calls: list[str] = []
    _fake_bitcode_tools(monkeypatch, calls)

    class FakeSelector:
        def __init__(self, *args, **kwargs):
            self.symbol_reader = self

        def read_symbols(self, _bc_path):
            return BitcodeSymbols()

        def cluster_entries(self, *, group_prefix, candidate_bcs, entries, **kwargs):
            plan = BitcodeScopePlan(
                group_name=f"{group_prefix}_1",
                mode="auto",
                entries=[str(entry) for entry in entries],
                selected_sources=[],
                selected_bcs=[str(candidate_bcs[0])],
            )
            return [
                EntryBitcodeCluster(
                    group_name=f"{group_prefix}_1",
                    entries=list(entries),
                    selected_bcs=[candidate_bcs[0]],
                    plan=plan,
                )
            ]

        def select(self, *, group_name, candidate_bcs, entries, **kwargs):
            return list(candidate_bcs), BitcodeScopePlan(
                group_name=group_name,
                mode="auto",
                entries=[str(entry) for entry in entries],
                selected_sources=[],
                selected_bcs=[str(path) for path in candidate_bcs],
            )

    monkeypatch.setattr("zscope.retrieval.build_llvm.EntryBitcodeSelector", FakeSelector)

    builder = BitcodeBuilder(
        source_root=source_root,
        compile_commands_path=compile_commands,
        output_dir=output_dir,
        gclang_path="gclang",
        get_bc_path="get-bc",
        llvm_link_path="llvm-link",
    )
    original_variants = builder._exclusive_pool_link_variants
    variant_groups: list[str] = []

    def record_variant_group(**kwargs):
        variant_groups.append(str(kwargs["group_name"]))
        return original_variants(**kwargs)

    monkeypatch.setattr(builder, "_exclusive_pool_link_variants", record_variant_group)

    result = builder.build(
        scope_config=BitcodeScopeConfig(mode="auto"),
        entry_functions=["api"],
        knowledge_db=object(),
        project_root=source_root,
        auto_entry_clusters=True,
        saber_groups=True,
    )

    assert sorted(result) == ["entry_cluster_1", "saber:default"]
    assert variant_groups == ["default"]
    assert Counter(calls)["llvm-link"] == 2
    assert list(output_dir.glob("merged_default_*.bc"))


def test_explicit_svf_group_can_be_entry_clustered(
    tmp_path: Path,
    monkeypatch,
) -> None:
    source_root, compile_commands = _write_multi_compile_commands(tmp_path, 2)
    output_dir = tmp_path / ".zscope_bc"
    calls: list[str] = []
    cluster_prefixes: list[str] = []
    _fake_bitcode_tools(monkeypatch, calls)

    class FakeSelector:
        def __init__(self, *args, **kwargs):
            self.symbol_reader = self

        def read_symbols(self, _bc_path):
            return BitcodeSymbols()

        def cluster_entries(self, *, group_prefix, candidate_bcs, entries, **kwargs):
            cluster_prefixes.append(group_prefix)
            plan = BitcodeScopePlan(
                group_name=f"{group_prefix}_1",
                mode="auto",
                entries=[str(entry) for entry in entries],
                selected_sources=[],
                selected_bcs=[str(path) for path in candidate_bcs],
            )
            return [
                EntryBitcodeCluster(
                    group_name=f"{group_prefix}_1",
                    entries=list(entries),
                    selected_bcs=list(candidate_bcs),
                    plan=plan,
                )
            ]

        def select(self, *args, **kwargs):  # pragma: no cover - should not be used here
            raise AssertionError("explicit groups should use entry clustering")

    monkeypatch.setattr("zscope.retrieval.build_llvm.EntryBitcodeSelector", FakeSelector)

    builder = BitcodeBuilder(
        source_root=source_root,
        compile_commands_path=compile_commands,
        output_dir=output_dir,
        gclang_path="gclang",
        get_bc_path="get-bc",
        llvm_link_path="llvm-link",
    )
    result = builder.build(
        groups={"alpha": []},
        scope_config=BitcodeScopeConfig(mode="auto"),
        entry_functions=["api_alpha"],
        knowledge_db=object(),
        project_root=source_root,
        auto_entry_clusters=True,
    )

    assert cluster_prefixes == ["alpha__entry_cluster"]
    assert sorted(result) == ["alpha__entry_cluster_1"]
    assert list(output_dir.glob("merged_alpha__entry_cluster_1_*.bc"))


def test_entry_cluster_links_directly_without_exclusive_pool_variants(
    tmp_path: Path,
    monkeypatch,
) -> None:
    source_root, compile_commands = _write_multi_compile_commands(tmp_path, 2)
    output_dir = tmp_path / ".zscope_bc"
    calls: list[str] = []
    _fake_bitcode_tools(monkeypatch, calls)

    class FakeSelector:
        def __init__(self, *args, **kwargs):
            self.symbol_reader = self

        def read_symbols(self, _bc_path):
            return BitcodeSymbols()

        def cluster_entries(self, *, group_prefix, candidate_bcs, entries, **kwargs):
            plan = BitcodeScopePlan(
                group_name=f"{group_prefix}_1",
                mode="auto",
                entries=[str(entry) for entry in entries],
                selected_sources=[],
                selected_bcs=[str(path) for path in candidate_bcs],
            )
            return [
                EntryBitcodeCluster(
                    group_name=f"{group_prefix}_1",
                    entries=list(entries),
                    selected_bcs=list(candidate_bcs),
                    plan=plan,
                )
            ]

    monkeypatch.setattr("zscope.retrieval.build_llvm.EntryBitcodeSelector", FakeSelector)

    builder = BitcodeBuilder(
        source_root=source_root,
        compile_commands_path=compile_commands,
        output_dir=output_dir,
        gclang_path="gclang",
        get_bc_path="get-bc",
        llvm_link_path="llvm-link",
    )

    def fail_variants(**_kwargs):
        raise AssertionError("entry clusters should link directly")

    monkeypatch.setattr(builder, "_exclusive_pool_link_variants", fail_variants)

    result = builder.build(
        scope_config=BitcodeScopeConfig(
            mode="auto",
            exclusive_pools=[{"name": "pool", "paths": ["src/**"]}],
        ),
        entry_functions=["api"],
        knowledge_db=object(),
        project_root=source_root,
        auto_entry_clusters=True,
    )

    assert sorted(result) == ["entry_cluster_1"]
    assert list(output_dir.glob("merged_entry_cluster_1_*.bc"))


def test_link_deduplicates_identical_same_source_variants_but_keeps_identities(
    tmp_path: Path,
    monkeypatch,
) -> None:
    from zscope.retrieval.indexing_runtime import MeasuredProcess

    source_root = tmp_path / "project"
    source_root.mkdir()
    source = source_root / "shared.c"
    source.write_text("int shared(void) { return 1; }\n", encoding="utf-8")
    compile_commands = tmp_path / "compile_commands.json"
    compile_commands.write_text("[]", encoding="utf-8")
    output_dir = tmp_path / ".zscope_bc"
    output_dir.mkdir()
    first = output_dir / "first.bc"
    second = output_dir / "second.bc"
    first.write_bytes(b"identical-bitcode")
    second.write_bytes(b"identical-bitcode")
    commands: list[list[str]] = []

    def fake_run_process(command, **_kwargs):
        commands.append([str(value) for value in command])
        output = Path(command[command.index("-o") + 1])
        output.write_bytes(b"merged")
        return MeasuredProcess(0, "", "", {})

    monkeypatch.setattr("zscope.retrieval.build_llvm.run_process", fake_run_process)
    builder = BitcodeBuilder(
        source_root=source_root,
        compile_commands_path=compile_commands,
        output_dir=output_dir,
        llvm_link_path="llvm-link",
    )
    builder._manifest = {
        "version": builder._MANIFEST_VERSION,
        "bitcode": {
            str(first.resolve()): {
                "command": {"source": str(source), "output": "one.o"}
            },
            str(second.resolve()): {
                "command": {"source": str(source), "output": "two.o"}
            },
        },
    }
    builder._bc_to_src = {
        first.resolve(): source.resolve(),
        second.resolve(): source.resolve(),
    }

    merged = builder._link_all([first, second], "same_source")

    assert merged is not None
    linked_inputs = commands[0][commands[0].index("-o") + 2 :]
    assert linked_inputs == [str(first.resolve())]
    assert builder._group_inputs["same_source"] == [first.resolve(), second.resolve()]
    identities = builder.group_tu_identities("same_source")
    assert len(identities["command_ids"]) == 2
    assert identities["variant_sources"] == {str(source.resolve()): 2}
    linked = builder._manifest["linked"]["same_source"]
    assert linked["inputs"] == [str(first.resolve()), str(second.resolve())]
    assert linked["physical_inputs"] == [str(first.resolve())]
    assert linked["identical_source_variant_aliases"] == [
        {
            "source": str(source.resolve()),
            "representative_bc": str(first.resolve()),
            "alias_bc": str(second.resolve()),
            "bitcode_sha256": hashlib.sha256(b"identical-bitcode").hexdigest(),
        }
    ]


def test_link_does_not_collapse_different_bitcode_or_different_sources(
    tmp_path: Path,
) -> None:
    source_root = tmp_path / "project"
    source_root.mkdir()
    source_a = source_root / "a.c"
    source_b = source_root / "b.c"
    source_a.write_text("int a(void) { return 1; }\n", encoding="utf-8")
    source_b.write_text("int b(void) { return 1; }\n", encoding="utf-8")
    compile_commands = tmp_path / "compile_commands.json"
    compile_commands.write_text("[]", encoding="utf-8")
    output_dir = tmp_path / ".zscope_bc"
    output_dir.mkdir()
    first = output_dir / "first.bc"
    changed = output_dir / "changed.bc"
    other_source = output_dir / "other-source.bc"
    first.write_bytes(b"same-bytes")
    changed.write_bytes(b"different-bytes")
    other_source.write_bytes(b"same-bytes")
    builder = BitcodeBuilder(
        source_root=source_root,
        compile_commands_path=compile_commands,
        output_dir=output_dir,
    )
    builder._bc_to_src = {
        first.resolve(): source_a.resolve(),
        changed.resolve(): source_a.resolve(),
        other_source.resolve(): source_b.resolve(),
    }

    physical, aliases = builder._deduplicate_identical_source_variants(
        [first, changed, other_source]
    )

    assert physical == [first.resolve(), changed.resolve(), other_source.resolve()]
    assert aliases == []


def test_entry_cluster_layout_reused_when_fingerprint_unchanged(
    tmp_path: Path,
    monkeypatch,
) -> None:
    source_root, compile_commands = _write_multi_compile_commands(tmp_path, 2)
    output_dir = tmp_path / ".zscope_bc"
    calls: list[str] = []
    cluster_calls = {"count": 0}
    _fake_bitcode_tools(monkeypatch, calls)

    class FakeSelector:
        def __init__(self, *args, **kwargs):
            self.symbol_reader = self

        def read_symbols(self, _bc_path):
            return BitcodeSymbols()

        def cluster_entries(self, *, group_prefix, candidate_bcs, entries, **kwargs):
            cluster_calls["count"] += 1
            if cluster_calls["count"] > 1:
                raise AssertionError("cluster layout should have been reused")
            plan = BitcodeScopePlan(
                group_name=f"{group_prefix}_1",
                mode="auto",
                entries=[str(entry) for entry in entries],
                selected_sources=[],
                selected_bcs=[str(candidate_bcs[0])],
            )
            return [
                EntryBitcodeCluster(
                    group_name=f"{group_prefix}_1",
                    entries=list(entries),
                    selected_bcs=[candidate_bcs[0]],
                    plan=plan,
                )
            ]

        def select(self, *, group_name, candidate_bcs, entries, **kwargs):
            return list(candidate_bcs), BitcodeScopePlan(
                group_name=group_name,
                mode="auto",
                entries=[str(entry) for entry in entries],
                selected_sources=[],
                selected_bcs=[str(path) for path in candidate_bcs],
            )

    monkeypatch.setattr("zscope.retrieval.build_llvm.EntryBitcodeSelector", FakeSelector)

    builder = BitcodeBuilder(
        source_root=source_root,
        compile_commands_path=compile_commands,
        output_dir=output_dir,
        gclang_path="gclang",
        get_bc_path="get-bc",
        llvm_link_path="llvm-link",
    )
    kwargs = dict(
        scope_config=BitcodeScopeConfig(mode="auto"),
        entry_functions=["api"],
        knowledge_db=object(),
        project_root=source_root,
        auto_entry_clusters=True,
    )

    first = builder.build(**kwargs)
    second = builder.build(**kwargs)

    assert sorted(first) == ["entry_cluster_1"]
    assert second == first
    assert cluster_calls["count"] == 1


def test_entry_cluster_layout_fingerprint_includes_strategy_version(
    tmp_path: Path,
    monkeypatch,
) -> None:
    source_root, compile_commands = _write_multi_compile_commands(tmp_path, 1)
    output_dir = tmp_path / ".zscope_bc"
    output_dir.mkdir()
    bc = output_dir / "file_0.bc"
    bc.write_text("bitcode", encoding="utf-8")
    bc_to_src = {bc.resolve(): source_root / "file_0.c"}
    builder = BitcodeBuilder(
        source_root=source_root,
        compile_commands_path=compile_commands,
        output_dir=output_dir,
        gclang_path="gclang",
        get_bc_path="get-bc",
        llvm_link_path="llvm-link",
    )

    current_fingerprint = builder._entry_cluster_layout_fingerprint(
        group_name="default",
        candidate_bcs=[bc],
        bc_to_src=bc_to_src,
        entries=["api"],
        scope_config=BitcodeScopeConfig(mode="auto"),
    )
    monkeypatch.setattr(
        build_llvm_module,
        "ENTRY_CLUSTER_STRATEGY_VERSION",
        "legacy_ordered_greedy_v0",
    )
    legacy_fingerprint = builder._entry_cluster_layout_fingerprint(
        group_name="default",
        candidate_bcs=[bc],
        bc_to_src=bc_to_src,
        entries=["api"],
        scope_config=BitcodeScopeConfig(mode="auto"),
    )

    assert legacy_fingerprint != current_fingerprint

    layout_path = output_dir / "entry_cluster_layout_default.json"
    plan = BitcodeScopePlan(
        group_name="entry_cluster_1",
        mode="auto",
        entries=["api"],
        selected_sources=[],
        selected_bcs=[str(bc.resolve())],
    )
    builder._write_entry_cluster_layout(
        layout_path,
        legacy_fingerprint,
        [
            EntryBitcodeCluster(
                group_name="entry_cluster_1",
                entries=["api"],
                selected_bcs=[bc.resolve()],
                plan=plan,
            )
        ],
    )

    assert builder._load_entry_cluster_layout(layout_path, current_fingerprint, ["api"]) is None


def test_exclusive_pool_duplicate_symbols_split_link_variants(
    tmp_path: Path,
    monkeypatch,
) -> None:
    source_root, compile_commands = _write_exclusive_pool_compile_commands(tmp_path)
    output_dir = tmp_path / ".zscope_bc"
    calls: list[str] = []
    _fake_exclusive_pool_tools(monkeypatch, calls)

    builder = BitcodeBuilder(
        source_root=source_root,
        compile_commands_path=compile_commands,
        output_dir=output_dir,
        gclang_path="gclang",
        get_bc_path="get-bc",
        llvm_link_path="llvm-link",
    )
    result = builder.build(
        scope_config=BitcodeScopeConfig(
            mode="full",
            exclusive_pools=[
                {"name": "normal", "paths": ["src/pool/normal/**"]},
                {"name": "compat", "paths": ["src/pool/compat/**"]},
            ],
        )
    )

    assert sorted(result) == ["default__compat", "default__normal"]
    assert Counter(calls)["llvm-link"] == 2
    assert list(output_dir.glob("merged_default__normal_*.bc"))
    assert list(output_dir.glob("merged_default__compat_*.bc"))

    plan = json.loads((output_dir / "bitcode_scope_default.json").read_text(encoding="utf-8"))
    assert [item["symbol"] for item in plan["duplicate_symbols"]] == ["A"]
    assert sorted(item["exclusive_pool"] for item in plan["link_variants"]) == ["compat", "normal"]
    for variant in plan["link_variants"]:
        text = "\n".join(Path(path).read_text(encoding="utf-8") for path in variant["selected_bcs"])
        assert not ("normal" in text and "compat" in text)


def test_unclassified_duplicate_provider_becomes_default_variant_and_pulls_common_deps(
    tmp_path: Path,
) -> None:
    source_root = tmp_path / "project"
    compile_commands = tmp_path / "compile_commands.json"
    compile_commands.write_text("[]", encoding="utf-8")
    normal_bc = tmp_path / "bc" / "normal.bc"
    compat_bc = tmp_path / "bc" / "compat.bc"
    common_bc = tmp_path / "bc" / "common.bc"
    for bc in (normal_bc, compat_bc, common_bc):
        bc.parent.mkdir(parents=True, exist_ok=True)
        bc.write_text(bc.stem, encoding="utf-8")

    class FakeSymbolReader:
        def read_symbols(self, bc_path: Path) -> BitcodeSymbols:
            if bc_path.name == "normal.bc":
                return BitcodeSymbols(
                    defined={"A"},
                    undefined={"helper"},
                    external_defined={"A"},
                )
            if bc_path.name == "compat.bc":
                return BitcodeSymbols(
                    defined={"A"},
                    undefined={"helper"},
                    external_defined={"A"},
                )
            if bc_path.name == "common.bc":
                return BitcodeSymbols(
                    defined={"helper"},
                    undefined=set(),
                    external_defined={"helper"},
                )
            return BitcodeSymbols()

    builder = BitcodeBuilder(
        source_root=source_root,
        compile_commands_path=compile_commands,
        output_dir=tmp_path / ".zscope_bc",
    )
    bc_to_src = {
        normal_bc.resolve(): source_root / "ssp/src/ose/vfs/v_vfs/src/normal/v.c",
        compat_bc.resolve(): source_root / "ssp/src/ose/vfs/v_vfs/src/lite/v.c",
        common_bc.resolve(): source_root / "ssp/src/ose/vfs/common/helper.c",
    }
    builder._bc_to_src = dict(bc_to_src)

    variants, duplicates = builder._exclusive_pool_link_variants(
        group_name="default",
        bc_files=[normal_bc, compat_bc],
        all_bcs=[normal_bc, compat_bc, common_bc],
        bc_to_src=bc_to_src,
        pool_classifier=ExclusivePoolClassifier(
            source_root=source_root,
            project_root=source_root,
            pools=[{"name": "lite", "paths": [".*/lite/.*"]}],
        ),
        symbol_reader=FakeSymbolReader(),
    )

    assert [item["symbol"] for item in duplicates] == ["A"]
    assert [variant["exclusive_pool"] for variant in variants] == ["default", "lite"]

    by_pool = {variant["exclusive_pool"]: variant for variant in variants}
    default_names = {Path(path).name for path in by_pool["default"]["bc_files"]}
    lite_names = {Path(path).name for path in by_pool["lite"]["bc_files"]}
    assert default_names == {"normal.bc", "common.bc"}
    assert lite_names == {"compat.bc", "common.bc"}
    assert by_pool["default"]["dependency_closure_added"] == [common_bc.resolve().as_posix()]
    assert by_pool["lite"]["dependency_closure_added"] == [common_bc.resolve().as_posix()]


def test_shared_pool_dependency_is_reused_except_for_declared_conflict(
    tmp_path: Path,
) -> None:
    source_root = tmp_path / "project"
    compile_commands = tmp_path / "compile_commands.json"
    compile_commands.write_text("[]", encoding="utf-8")
    normal_bc = tmp_path / "bc" / "normal.bc"
    lite_bc = tmp_path / "bc" / "lite.bc"
    liteos_bc = tmp_path / "bc" / "liteos.bc"
    generic_bc = tmp_path / "bc" / "generic.bc"
    for bc in (normal_bc, lite_bc, liteos_bc, generic_bc):
        bc.parent.mkdir(parents=True, exist_ok=True)
        bc.write_text(bc.stem, encoding="utf-8")

    class FakeSymbolReader:
        def read_symbols(self, bc_path: Path) -> BitcodeSymbols:
            if bc_path.name in {"normal.bc", "lite.bc", "liteos.bc"}:
                return BitcodeSymbols(
                    defined={"A"},
                    undefined={"helper"},
                    external_defined={"A"},
                )
            if bc_path.name == "generic.bc":
                return BitcodeSymbols(
                    defined={"helper"},
                    undefined=set(),
                    external_defined={"helper"},
                )
            return BitcodeSymbols()

    builder = BitcodeBuilder(
        source_root=source_root,
        compile_commands_path=compile_commands,
        output_dir=tmp_path / ".zscope_bc",
    )
    bc_to_src = {
        normal_bc.resolve(): source_root / "src/pool/normal/v.c",
        lite_bc.resolve(): source_root / "src/pool/lite/v.c",
        liteos_bc.resolve(): source_root / "src/pool/liteos/v.c",
        generic_bc.resolve(): source_root / "src/pool/generic/helper.c",
    }
    builder._bc_to_src = dict(bc_to_src)

    variants, _duplicates = builder._exclusive_pool_link_variants(
        group_name="default",
        bc_files=[normal_bc, lite_bc, liteos_bc],
        all_bcs=[normal_bc, lite_bc, liteos_bc, generic_bc],
        bc_to_src=bc_to_src,
        pool_classifier=ExclusivePoolClassifier(
            source_root=source_root,
            project_root=source_root,
            pools=[
                {"name": "normal", "paths": [".*/normal/.*"]},
                {"name": "lite", "paths": [".*/lite/.*"]},
                {"name": "liteos", "paths": [".*/liteos/.*"]},
            ],
            shared_pools=[
                {
                    "name": "generic",
                    "paths": [".*/generic/.*"],
                    "conflicts_with": ["liteos"],
                }
            ],
        ),
        symbol_reader=FakeSymbolReader(),
    )

    by_pool = {variant["exclusive_pool"]: variant for variant in variants}
    assert set(by_pool) == {"normal", "lite", "liteos"}
    assert {Path(path).name for path in by_pool["normal"]["bc_files"]} == {
        "normal.bc",
        "generic.bc",
    }
    assert {Path(path).name for path in by_pool["lite"]["bc_files"]} == {
        "lite.bc",
        "generic.bc",
    }
    assert {Path(path).name for path in by_pool["liteos"]["bc_files"]} == {"liteos.bc"}
    assert by_pool["normal"]["shared_pools"] == ["generic"]
    assert by_pool["lite"]["shared_pools"] == ["generic"]
    assert by_pool["liteos"]["shared_pools"] == []
    assert by_pool["liteos"]["excluded_conflicting_bcs"] == [generic_bc.resolve().as_posix()]


def test_path_can_have_exclusive_and_shared_pool_metadata(tmp_path: Path) -> None:
    source_root = tmp_path / "project"
    src = source_root / "src" / "pool" / "lite" / "generic" / "helper.c"
    classifier = ExclusivePoolClassifier(
        source_root=source_root,
        project_root=source_root,
        pools=[{"name": "lite", "paths": [".*/lite/.*"]}],
        shared_pools=[{"name": "generic", "paths": [".*/generic/.*"]}],
    )

    assert classifier.pool_for_source(src) == "lite"
    assert classifier.shared_pools_for_source(src) == ["generic"]


def test_sanitize_rewrites_filename_define_fragments_from_whitespace_split() -> None:
    args = [
        "cc",
        r"""-D__FILENAME__='\"$notdir""",
        r"""\$(patsubst""",
        r"""\"%\",%,main.c))\"'""",
        "-DKEEP=1",
        "-c",
        "src/main.c",
    ]

    cleaned = BitcodeBuilder._sanitize_args(args, "main.c")

    assert cleaned == ["cc", '-D__FILENAME__="main.c"', "-DKEEP=1", "-c", "src/main.c"]


def test_sanitize_preserves_split_d_filename_define_without_make_syntax() -> None:
    args = ["cc", "-D", "__FILENAME__=main.c", "-D", "KEEP=1", "src/main.c"]

    cleaned = BitcodeBuilder._sanitize_args(args, "main.c")

    assert cleaned == args


def test_sanitize_rewrites_vos_filename_define() -> None:
    args = [
        "cc",
        r"""-D__VOSFILENAME__='\"$(notdir""",
        r"""$(patsubst""",
        r"""\"%\",%,src/platform.c))\"'""",
        "src/platform.c",
    ]

    cleaned = BitcodeBuilder._sanitize_args(args, "src/platform.c")

    assert cleaned == ["cc", '-D__VOSFILENAME__="platform.c"', "src/platform.c"]


def test_sanitize_drops_split_d_unexpanded_make_file_macro() -> None:
    args = ["cc", "-D", '__FILE__="$(notdir $<)"', "-D", "KEEP=1", "-c", "src/main.c"]

    cleaned = BitcodeBuilder._sanitize_args(args, "src/main.c")

    assert cleaned == ["cc", "-D", "KEEP=1", "-c", "src/main.c"]
