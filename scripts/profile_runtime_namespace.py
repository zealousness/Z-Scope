"""Measure filesystem work on synthetic paths. Run in Linux from the repository root.

The default suite is small. --case large exercises the 580-view layout separately.
It only needs local temporary files. No compiler, job database or model is started.
"""

from __future__ import annotations

import argparse
from collections import Counter
from contextlib import ExitStack, contextmanager
import gc
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any, Iterator
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zscope.retrieval import directory_membership, indexing_identity as identity
from zscope.retrieval.code_index import _JobRuntimeOutputs
from zscope.retrieval.directory_changes import DirectoryJournal


def memory() -> dict[str, float]:
    values = {}
    for row in Path("/proc/self/status").read_text().splitlines():
        field, _, value = row.partition(":")
        if field in {"VmRSS", "VmHWM", "VmSwap"}:
            values[field] = round(int(value.split()[0]) / 1024, 2)
    return values


@contextmanager
def measure(case: str, *, detail: bool = False, **inputs: Any) -> Iterator[dict[str, Any]]:
    """Record method calls and elapsed time together. Nested counters overlap."""
    calls: Counter[str] = Counter()
    row = {"case": case, **inputs}
    with ExitStack() as stack:

        def count(owner: Any, name: str) -> None:
            original = getattr(owner, name)

            def observed(*args: Any, **kwargs: Any) -> Any:
                value = original(*args, **kwargs)
                if name == "_walk_membership_root":
                    group = "footprint" if args[4] else "search"
                    calls[group] += 1
                    calls[group + "_entries"] += len(value.entries)
                elif name == "read_directory":
                    group = "footprint" if args[1] else "search"
                    calls[group + "_directories_read"] += 1
                    calls[group + "_rows_read"] += len(value.rows)
                elif name == "changes":
                    calls["journal_checks"] += 1
                    if value is None:
                        calls["journal_lost"] += 1
                    else:
                        calls["changed_names"] += len(value)
                elif name == "__truediv__":
                    if isinstance(args[1], str) and args[1].startswith("missing-"):
                        calls["candidate_joins"] += 1
                else:
                    calls[name] += 1
                return value

            stack.enter_context(patch.object(owner, name, observed))

        count(identity, "_walk_membership_root")
        count(directory_membership, "read_directory")
        count(identity, "read_directory")
        count(os, "scandir")
        count(DirectoryJournal, "changes")
        count(identity, "_physical_chain")
        count(identity, "_lookup_path_state")
        if detail or case == "seed":
            count(identity, "_same_entry")
        if detail:
            count(Path, "resolve")
            count(Path, "is_symlink")
            count(Path, "__truediv__")
            # Include failed stat() attempts for absent names.
            stat = os.stat

            def count_stat(*args: Any, **kwargs: Any) -> Any:
                calls["stat"] += 1
                return stat(*args, **kwargs)

            stack.enter_context(patch.object(os, "stat", count_stat))
        start = memory()
        begin = time.perf_counter()
        yield row
        seconds = time.perf_counter() - begin
        end = memory()
    row.update(
        calls=calls,
        seconds=round(seconds, 4),
        rss_delta_mib=round(end["VmRSS"] - start["VmRSS"], 2),
        rss_mib=end["VmRSS"],
        peak_mib=end["VmHWM"],
        swap_mib=end["VmSwap"],
    )
    print(json.dumps(row, sort_keys=True), flush=True)


def fixture(
    base: Path,
    contexts: dict[int, dict[str, Any]],
    *,
    protected: frozenset[Path] = frozenset(),
    candidates: frozenset[Path] = frozenset(),
) -> _JobRuntimeOutputs:
    """Isolate the real path methods without opening a job or issuing a writer."""
    job = object.__new__(_JobRuntimeOutputs)
    job._run_dir = base / "run"
    job._run_dir.mkdir()
    job._contexts = {str(key): row for key, row in contexts.items()}
    job._navigation_contexts = {}
    job._protected = protected
    job._candidates = candidates
    return job


def populate(root: Path, files: int, width: int = 200) -> None:
    for i in range(files):
        if i % width == 0:
            directory = root / "nested" / f"volume-{i // width}"
            directory.mkdir(parents=True)
        (directory / f"header-long-name-{i:08d}.h").touch()


def roots_case(base: Path, case: str) -> None:
    """Hold the data constant. Vary overlap, or just one excluded name per view."""
    root = base / "inc"
    root.mkdir()
    roots = [root]
    nested = case == "nested"
    if nested:
        for i in range(15):
            child = roots[-1] / f"pkg{i}"
            child.mkdir()
            roots.append(child)
    populate(roots[-1], 12_000)
    for i in range(32):
        (roots[-1] / f"special-{i}.h").touch()
    contexts = {}
    for i in range(1 if nested else 32):
        excludes = {
            "external": [base / f"elsewhere-{i}"],
            "absent": [root / f"absent-{i}"],
            "different": [root / f"special-{i}.h"],
            "nested": [],
        }[case]
        contexts[i] = {
            "search_directories": identity.search_directories_snapshot(
                roots, exclude_paths=excludes
            ),
            "search_excludes": list(map(str, excludes)),
        }
    job = fixture(base, contexts)
    gc.collect()
    with measure(case, views=len(contexts), roots=len(roots)) as row:
        job._bind_namespace_views(set(roots))
        row["listings"] = len(
            {id(entry) for view in job._all_namespace_views for entry in view.baseline.values()}
        )
    with measure(case + "-recheck"):
        assert job._namespace_current()
    (roots[-1] / "added.h").touch()
    assert not job._namespace_current()


def lookups(base: Path, *, scale: str = "lookups") -> None:
    """Use the same header names and roots in distinct synthetic contexts."""
    src = base / "unit.c"
    src.touch()
    large = scale != "lookups"
    private = [base / f"private-{i}" for i in range(580)] if scale == "lookup-large" else []
    names = 1386 if private else (4053 if large else 32)
    width = (299 if private else 300) if large else 48
    roots = [base / f"root-{i}" for i in range(width)]
    for root in [*roots, *private]:
        root.mkdir()
    queries = [
        {
            "angled": True,
            "including_file": str(src),
            "found": False,
            "name": f"missing-{i}.h",
            "target_file": "",
        }
        for i in range(names)
    ]
    probes = {
        "version": "zscope.include-probes.v1",
        "search_directories": list(map(str, roots)),
        "queries": queries,
    }
    receipt = {
        "version": "zscope.include-lookups.v1",
        "complete": True,
        "unsupported_reasons": [],
        "resource_directory": str(base),
        "queries": [],
        "probe_lookups": [{**query, "operator": "__has_include"} for query in queries],
        "search_directories": [
            {"path": str(p), "classification": "angled", "framework": False, "header_map": False}
            for p in roots
        ],
        "configured_directories": [],
    }
    template = {
        "tool": {"capability": {"include_lookup_version": 1}},
        "command": {"directory": str(base), "arguments": []},
        "dependencies": {str(src): identity.file_digest(src)},
        "include_lookups": receipt,
        "include_probes": probes,
    }
    contexts = []
    for i in range(580 if large else 48):
        context = {**template, "build_context_id": str(i)}
        if private:
            extra = str(private[i])
            context["include_probes"] = {
                **probes,
                "search_directories": [*probes["search_directories"], extra],
            }
            directories = receipt["search_directories"]
            context["include_lookups"] = {
                **receipt,
                "search_directories": [*directories, {**directories[0], "path": extra}],
            }
        # The large fixture reuses read-only query records to isolate the
        # collector's own memory from the cost of constructing 580 inputs.
        contexts.append(context if large else json.loads(json.dumps(context)))
    for size in ((580,) if large else (1, 24, 48)):
        root_count = len(roots) + len(private)
        paths = identity._RuntimeLookupPaths()
        with measure("assemble", detail=True, views=size, names=names, roots=root_count) as row:
            for ctx in contexts[:size]:
                paths.add(ctx)
            # The runtime also accounts for the source directory.
            row["unique_paths"] = len(paths.paths)
            assert len(paths.paths) == (root_count + 1) * names
        del paths
        with measure("probe", detail=True, views=size, unique_paths=root_count * names):
            with identity.validation_pass_cache():
                for ctx in contexts[:size]:
                    assert identity.include_probes_current(
                        ctx["include_probes"], ctx["include_lookups"]
                    )
    (roots[-1] / "missing-31.h").touch()
    assert not identity.include_probes_current(probes, receipt)


def bind_simple(
    base: Path, protected: int = 0, candidates: frozenset[Path] = frozenset()
) -> _JobRuntimeOutputs:
    src = base / "include"
    src.mkdir(parents=True)
    inputs = frozenset(src / f"h{i}.h" for i in range(protected))
    for path in inputs:
        path.touch()
    context = {
        "search_directories": identity.search_directories_snapshot([src]),
        "search_excludes": [],
    }
    job = fixture(base, {0: context}, protected=inputs, candidates=candidates)
    job._bind_namespace_views({src})
    return job


def publish_file(job: _JobRuntimeOutputs, name: str) -> None:
    """Only the filesystem steps of writer(). No SQL, serialization or native checks."""
    assert job._namespace_current()
    target = job._run_dir / "instance-results" / name
    job._declare(target)
    target.touch()
    job._namespace.seal_created_directories()
    assert job._namespace_current()


def outputs(base: Path) -> None:
    for protected, files in ((100, 20), (200, 20), (200, 40)):
        job = bind_simple(base / f"d-{protected}-{files}", protected)
        with measure("declare", detail=True, protected=protected, files=files):
            for i in range(files):
                job._declare(job._run_dir / f"file-{i}.json")
    for files in (32, 64, 128, 4601):
        job = bind_simple(base / f"w-{files}")
        results = job._run_dir / "instance-results"
        job._declare(results, directory=True)
        results.mkdir()
        job._namespace.seal_created_directories()
        if files < 4601:
            with measure("consecutive", detail=True, files=files):
                for i in range(files):
                    publish_file(job, f"item-{i}.json")
        else:
            # Seed directly, then measure a single write in an already large run.
            for i in range(files):
                path = results / f"item-{i}.json"
                job._declare(path)
                path.touch()
        with measure("one-more", detail=True, existing=files):
            publish_file(job, "last.json")
        if files == 4601:
            with measure("one-more-warm", detail=True, existing=files + 1):
                publish_file(job, "warm.json")
        (results / "unowned.json").touch()
        assert not job._namespace_current()
        job._namespace.close()


def stream(base: Path) -> None:
    """Repeated publication through the actual temporary/link/readback protocol."""
    from zscope.orchestration.jobs.instance_results import _publish_immutable

    job = bind_simple(base)
    results = job._run_dir / "instance-results"
    job._declare(results, directory=True)
    with measure("stream", detail=True, files=4601):
        for i in range(4601):
            assert job._namespace_current()
            target = results / f"result-{i:04d}.json"
            job._declare(target)
            assert not _publish_immutable(target, b"{}")
            job._namespace.seal_created_directories()
            assert job._namespace_current()
    assert len(list(results.iterdir())) == 4601
    (results / ".unowned").touch()
    assert not job._namespace_current()
    job._namespace.close()


def in_root(base: Path) -> None:
    """The run directory itself is visible to a recursive search."""
    sub = base / "include"
    sub.mkdir()
    for i in range(4192):
        (sub / f"x{i}").touch()
    job = fixture(base, {0: {}})
    job._contexts["0"] = {
        "search_directories": identity.search_directories_snapshot([base]),
        "search_excludes": [],
    }
    job._bind_namespace_views({base})
    results = job._run_dir / "instance-results"
    job._declare(results, directory=True)
    results.mkdir()
    job._namespace.seal_created_directories()
    with measure("in-root", files=40):
        for i in range(40):
            publish_file(job, f"f-{i}")
    (sub / "new.h").touch()
    assert not job._namespace_current()
    job._namespace.close()


def absences(base: Path) -> None:
    for case in ("grouped", "scattered", "branch"):
        work = base / case
        parent = work / "headers"
        parent.mkdir(parents=True)
        if case == "scattered":
            parents = [parent / f"sub-{i}" for i in range(4096)]
            for directory in parents:
                directory.mkdir()
        else:
            parents = [parent if case == "grouped" else parent / "new"] * 4096
        paths = frozenset(p / f"missing-{i}.h" for i, p in enumerate(parents))
        job = bind_simple(work, candidates=paths)
        if case == "branch":
            (parent / "new").mkdir()
        with measure(case, paths=len(paths)):
            assert job._namespace_current()
        next(iter(paths)).touch()
        assert not job._namespace_current()


def large(base: Path) -> None:
    """End-to-end path-only exercise once paths and receipts have been collected."""
    from zscope.retrieval.build_context import active_input_validator, input_validation_pass

    shared = [base / f"inc-{i:03d}" for i in range(299)]
    private = [base / f"own-{i:03d}" for i in range(580)]
    roots = shared + private
    for root in roots:
        populate(root, 1500 if root in shared else 3, width=100)
        (root / "unit.c").touch()
    snapshot = identity.search_directories_snapshot(roots)
    common = {str(r): snapshot[str(r)] for r in shared}
    receipt = [str(base / "cache" / str(i)) for i in range(24)]
    contexts = {}
    for i, root in enumerate(private):
        row = {
            "search_directories": {**common, str(root): snapshot[str(root)]},
            "search_excludes": [*receipt, str(base / "other" / str(i))],
        }
        contexts[i] = json.loads(json.dumps(row))
    candidates = frozenset(roots[i % len(roots)] / f"missing-{i:07d}.h" for i in range(1_220_000))
    job = fixture(
        base, contexts, protected=frozenset(r / "unit.c" for r in roots), candidates=candidates
    )
    gc.collect()
    with measure("preflight", views=len(contexts), roots=len(roots), paths=len(candidates)):
        with input_validation_pass():
            for ctx in contexts.values():
                validator = active_input_validator(ctx)
                assert validator is not None and validator.searches(ctx["search_directories"])
    with measure("bind") as metrics:
        job._bind_namespace_views(set(roots))
        metrics["listings"] = len(
            {id(entry) for view in job._all_namespace_views for entry in view.baseline.values()}
        )
    with measure("unchanged"):
        assert job._namespace_current()
    with measure("stable-recheck"):
        assert job._namespace_current()
    results = job._run_dir / "instance-results"
    job._declare(results, directory=True)
    results.mkdir()
    job._namespace.seal_created_directories()
    with measure("one-more", existing=0):
        publish_file(job, "first.json")
    # Measure registering old output paths separately from publishing a new
    # result. Avoid attributing the cost of seeding 4,600 files to one write.
    with measure("seed", files=4600, protected=len(job._protected)):
        for i in range(4600):
            target = results / f"existing-{i}.json"
            job._declare(target)
            target.touch()
    with measure("one-more", existing=4601):
        publish_file(job, "last.json")
    with measure("one-more-warm", existing=4602):
        publish_file(job, "warm.json")
    (shared[0] / "added.h").touch()
    assert not job._namespace_current()
    job._namespace.close()


SMALL = ("external", "absent", "different", "nested", "lookups", "outputs", "absences", "in-root")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--case", choices=(*SMALL, "large", "stream", "lookup-large", "lookup-dense")
    )
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run without -O so that filesystem checks execute.")
    if args.case is None:
        # Isolate peak RSS and allocator state across layouts.
        for case in SMALL:
            subprocess.run([sys.executable, __file__, "--case", case], check=True)
        return
    with tempfile.TemporaryDirectory(prefix="namespace-") as directory:
        base = Path(directory).resolve()
        if args.case in {"lookups", "lookup-large", "lookup-dense"}:
            with patch.dict(os.environ, CPATH="", C_INCLUDE_PATH="", CPLUS_INCLUDE_PATH=""):
                lookups(base, scale=args.case)
        elif args.case == "outputs":
            outputs(base)
        elif args.case == "absences":
            absences(base)
        elif args.case == "large":
            large(base)
        elif args.case == "stream":
            stream(base)
        elif args.case == "in-root":
            in_root(base)
        else:
            roots_case(base, args.case)


if __name__ == "__main__":
    main()
