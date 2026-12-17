"""Filesystem work must scale with a job's unique inputs, not views × names."""

from collections import Counter
from contextlib import nullcontext
import gc
import json
import os
from pathlib import Path
import threading
from types import SimpleNamespace
import weakref

import pytest

from test_clang_batch import build, project  # noqa: F401 - shared native fixture
from zscope.retrieval import directory_changes
from zscope.retrieval import indexing_identity as identity
from zscope.retrieval.code_index import CodeIndex, _JobRuntimeOutputs


def _receipt(*roots, excludes=()):
    return {
        "search_directories": identity.search_directories_snapshot(roots, exclude_paths=excludes),
        "search_excludes": [str(p) for p in excludes],
    }


def _job(tmp_path, contexts, candidates, *, navigation=None, protected=(), provenance=()):
    job = object.__new__(_JobRuntimeOutputs)
    job._run_dir = tmp_path / "run"
    job._run_dir.mkdir(exist_ok=True)
    job._contexts = contexts
    job._navigation_contexts = navigation or {}
    job._candidates = frozenset(candidates)
    job._protected = frozenset(protected)
    job._bind_namespace_views(set(provenance))
    return job


def test_many_views_share_lookups_and_declarations_once_per_job(tmp_path, monkeypatch):
    common = tmp_path / "common"
    common.mkdir()
    protected = common / "original.h"
    protected.touch()
    roots = [tmp_path / f"root-{i}" for i in range(20)]
    for root in roots:
        root.mkdir()
    contexts = {i: _receipt(root, common) for i, root in enumerate(roots)}
    paths = {common / f"missing-{i}.h" for i in range(1000)}
    paths.update(root / f"sub-{i}" / "nested.h" for root in roots for i in range(25))
    names = {str(p) for p in paths}
    calls = Counter()
    original_lstat = os.lstat
    original_relative = Path.relative_to

    def lstat(path, *args, **kwargs):
        if str(path) in names:
            calls["candidate_lstat"] += 1
        return original_lstat(path, *args, **kwargs)

    def relative(path, *args, **kwargs):
        if path in paths:
            calls["candidate_relative"] += 1
        return original_relative(path, *args, **kwargs)

    def count(name):
        original = getattr(identity, name)

        def wrapped(*args, **kwargs):
            calls[name] += 1
            return original(*args, **kwargs)

        monkeypatch.setattr(identity, name, wrapped)

    monkeypatch.setattr(os, "lstat", lstat)
    monkeypatch.setattr(Path, "relative_to", relative)
    count("_walk_membership_root")
    count("_lookup_path_state")
    count("_same_entry")
    job = _job(tmp_path, contexts, paths, navigation={"copy": contexts[0]}, protected=[protected])
    assert len(job._all_namespace_views) == len(roots)
    assert job._navigation_views["copy"] is job._views[0]
    assert all(view.namespace is job._namespace for view in job._all_namespace_views)
    assert job._namespace.candidates is job._candidates
    assert calls["candidate_relative"] == 0
    assert calls["candidate_lstat"] == len(paths)
    assert calls["_walk_membership_root"] == len(roots) + 2  # Common and run directories.

    report = common / "report.json"
    job._declare(report)
    assert calls["_same_entry"] == 0  # An unused name cannot be a hard link.
    report.touch()
    calls.clear()
    assert job._namespace_current()
    assert calls["candidate_lstat"] == calls["candidate_relative"] == 0
    assert calls["_lookup_path_state"] == 0
    assert calls["_walk_membership_root"] == len(roots) + 2

    # An individual view must also notice a lookup change outside its own roots.
    other = roots[-1] / "sub-2" / "nested.h"
    other.parent.mkdir()
    other.touch()
    assert not job._views[0].current(job._views[0].raw)


def test_shared_job_keeps_search_receipts_and_excludes_separate(tmp_path):
    src = tmp_path / "src"
    ignored = src / "excluded"
    ignored.mkdir(parents=True)
    filtered, full = _receipt(src, excludes=(ignored,)), _receipt(src)
    stale = {**full, "search_directories": {str(src): "stale"}}
    job = _job(tmp_path, {"active": filtered}, [], navigation={"full": full, "stale": stale})
    active = job._views["active"]
    navigation = job._navigation_views["full"]
    assert "stale" not in job._navigation_views
    (ignored / "extra.h").touch()
    with identity.validation_pass_cache():
        assert active.current(active.raw)
        assert not active.current(navigation.raw)
        assert not navigation.current(navigation.raw)
    assert job._namespace_current()
    (job._run_dir / "unknown").touch()
    assert not job._namespace_current()
    with pytest.raises(ValueError, match="raw_namespace_changed"):
        _job(tmp_path, {"active": stale}, [])


def test_shared_roots_keep_one_recursive_listing_and_chain_per_pass(tmp_path, monkeypatch):
    common = [tmp_path / f"inc-{i}" for i in range(8)]
    private = [tmp_path / f"private-{i}" for i in range(6)]
    roots = common + private
    for root in roots:
        (root / "nested").mkdir(parents=True)
        (root / "nested" / "real.h").touch()
    run = tmp_path / "run"
    (run / ".git").mkdir(parents=True)
    (run / ".git" / "file").touch()
    protected = common[0] / "nested" / "real.h"
    candidates = [root / f"absent-{n}.h" for root in roots for n in range(3)]
    ignores = [tmp_path / "other" / str(i) for i in range(len(private))]
    contexts = {
        i: _receipt(*common, own, excludes=[ignores[0], ignores[i], ignores[i]])
        for i, own in enumerate(private)
    }
    expected = identity._search_membership(roots)
    footprint = identity._search_membership([run], include_all_names=True)
    chains = {root: identity._physical_chain(root) for root in roots}
    walks, physical = Counter(), Counter()
    walk, read_chain = identity._walk_membership_root, identity._physical_chain

    def count_walk(root, *args):
        walks[root] += 1
        return walk(root, *args)

    def count_chain(path, *args):
        physical[path] += 1
        return read_chain(path, *args)

    monkeypatch.setattr(identity, "_walk_membership_root", count_walk)
    monkeypatch.setattr(identity, "_physical_chain", count_chain)
    job = _job(tmp_path, contexts, candidates, protected=[protected], provenance=roots)
    namespace = job._namespace
    assert walks == Counter([*roots, run])
    assert physical == Counter([*roots, protected])
    assert namespace.provenance_chains == chains
    assert namespace.footprint_baseline == footprint
    assert all(g.parents is namespace.provenance_chains[g.directory] for g in namespace._absent)
    for i, view in job._views.items():
        assert view.baseline == {str(r): expected[str(r)] for r in [*common, private[i]]}
        for root in common:
            assert view.baseline[str(root)] is job._views[0].baseline[str(root)]

    walks.clear()
    physical.clear()
    with identity.validation_pass_cache(fresh=True) as cache:
        for view in job._views.values():
            assert view.current(view.raw)
            observed = cache.search_membership(view.raw, exclude_paths=view.excludes)
            assert all(observed[root] is baseline for root, baseline in view.baseline.items())
    assert walks == Counter([*roots, run])
    assert physical == Counter(roots)


@pytest.mark.parametrize("hidden_first", [True, False])
def test_external_exclusions_account_for_directory_links(tmp_path, hidden_first):
    root, target, elsewhere = tmp_path / "include", tmp_path / "include-alt", tmp_path / "other"
    for directory in (root, target, elsewhere):
        directory.mkdir()
    (root / "link").symlink_to(target, target_is_directory=True)
    alias = tmp_path / "excluded-alias"
    alias.symlink_to(target, target_is_directory=True)
    visible = _receipt(root, excludes=[elsewhere])
    hidden = _receipt(root, excludes=[alias])
    assert hidden["search_directories"] != visible["search_directories"]
    contexts = {"hidden": hidden, "visible": visible}
    if not hidden_first:
        contexts = dict(reversed(contexts.items()))
    job = _job(tmp_path, contexts, [])
    for view in job._views.values():
        assert view.baseline == identity._search_membership([root], exclude_paths=view.excludes)
    assert job._namespace_current()
    alias.unlink()
    alias.symlink_to(elsewhere, target_is_directory=True)
    assert not job._namespace_current()


def test_equal_listings_under_different_local_filters_can_diverge_later(tmp_path):
    src = tmp_path / "include"
    src.mkdir()
    a, b = src / "a.h", src / "b.h"
    contexts = {"a": _receipt(src, excludes=[a]), "b": _receipt(src, excludes=[b])}
    job = _job(tmp_path, contexts, [])
    first, second = job._views["a"], job._views["b"]
    assert first.baseline[str(src)] is second.baseline[str(src)]
    a.touch()
    with identity.validation_pass_cache():
        assert first.current(first.raw)
        assert not second.current(second.raw)


def test_nested_roots_and_distinct_filters_share_only_directory_rows(tmp_path, monkeypatch):
    root = tmp_path / "include"
    nested = root / "sub"
    deep = nested / "内层"
    deep.mkdir(parents=True)
    names = [deep / f"file-{i}.h" for i in range(4097)]
    for path in names:
        path.touch()
    (deep / 'escaped"\n.h').touch()
    (nested / "broken").symlink_to("absent.h")
    (root / "link").symlink_to(deep)
    excludes = [names[0], names[-1], nested, deep / "absent.h", root / "absent"]
    roots = (root, nested, deep)
    contexts = {i: _receipt(*roots, excludes=[path]) for i, path in enumerate(excludes)}
    expected = [identity._search_membership(roots, exclude_paths=[p]) for p in excludes]
    calls = Counter()
    scandir = os.scandir

    def counted(directory):
        calls[str(directory)] += 1
        return scandir(directory)

    monkeypatch.setattr(os, "scandir", counted)
    job = _job(tmp_path, contexts, [])
    assert calls == Counter(map(str, (*roots, job._run_dir)))
    shared = set()
    for i, view in job._views.items():
        assert view.baseline == expected[i]
        for digest, listing in view.baseline.values():
            assert digest == identity.digest_json(list(listing))
            assert len(listing) == len(tuple(listing))
            shared.update(id(part.directory) for part in listing.parts)
    assert len(shared) == len(roots)
    calls.clear()
    assert job._namespace_current()
    assert calls == Counter(map(str, (*roots, job._run_dir)))
    (deep / "absent.h").touch()
    assert not job._namespace_current()


def test_direct_missing_filters_share_work_but_not_an_existing_ancestor(tmp_path, monkeypatch):
    root = tmp_path / "inc"
    sub = root / "sub"
    sub.mkdir(parents=True)
    paths = [root / f"absent-{i}" for i in range(32)]
    hidden = _receipt(root, excludes=[sub / "absent.h"])
    contexts = {i: _receipt(root, excludes=[p]) for i, p in enumerate(paths)}
    contexts[32] = hidden
    assert hidden["search_directories"] != contexts[0]["search_directories"]
    calls = Counter()
    walk = identity._walk_membership_root

    def counted(path, *args):
        calls[path] += 1
        return walk(path, *args)

    monkeypatch.setattr(identity, "_walk_membership_root", counted)
    job = _job(tmp_path, contexts, [])
    assert calls[root] == 2
    paths[0].touch()
    assert job._views[0].current(job._views[0].raw)
    assert not job._views[1].current(job._views[1].raw)


def test_standalone_nested_snapshots_read_each_directory_once(tmp_path, monkeypatch):
    parent = tmp_path / "headers"
    child = parent / "nested"
    nested = child / "inner"
    sibling = tmp_path / "headers-old"
    nested.mkdir(parents=True)
    sibling.mkdir()
    (nested / "keep.h").touch()
    (nested / "skip.h").touch()
    roots = [child, sibling, nested, parent, child]
    excluded = [nested / "skip.h"]
    expected = {
        path: entry[0]
        for path, entry in identity._search_membership(roots, exclude_paths=excluded).items()
    }
    calls = Counter()
    scandir = os.scandir

    def counted(path):
        calls[str(path)] += 1
        return scandir(path)

    monkeypatch.setattr(os, "scandir", counted)
    assert identity.search_directories_snapshot(iter(roots), exclude_paths=excluded) == expected
    assert calls == Counter(expected.keys())
    calls.clear()
    assert identity.InputValidator(excluded).directories(roots) == expected
    assert calls == Counter(expected.keys())
    assert not identity._nested_roots([sibling, parent])


def test_input_pass_shares_digests_without_retaining_or_substituting_listings(
    tmp_path, monkeypatch
):
    from zscope.retrieval.build_context import active_input_validator, input_validation_pass

    root, target = tmp_path / "include", tmp_path / "external"
    root.mkdir()
    target.mkdir()
    (root / "nested").mkdir()
    (root / "nested" / "header.h").touch()
    (root / "link").symlink_to(target)
    rows = [_receipt(root, excludes=[tmp_path / f"cache-{i}"]) for i in range(12)]
    hidden = _receipt(root, excludes=[target])
    assert hidden["search_directories"] != rows[0]["search_directories"]
    walks = []
    original = identity._walk_membership_root

    def counted(directory, *args):
        walks.append(directory)
        return original(directory, *args)

    monkeypatch.setattr(identity, "_walk_membership_root", counted)
    with identity.validation_pass_cache() as cache, input_validation_pass():
        for row in [hidden, *rows]:
            assert active_input_validator(row).searches(row["search_directories"])
        assert walks == [root, root]
        state = cache.memberships[str(root)]
        assert not state.listings and not state.by_digest
        # A later full comparison still needs the names and link targets.
        listing = cache.search_membership(rows[0]["search_directories"])
        assert ("nested/header.h", "") in listing[str(root)][1]
        assert walks == [root] * 3

    (root / "added.h").touch()
    with input_validation_pass():
        assert not active_input_validator(rows[0]).searches(rows[0]["search_directories"])
    assert walks == [root] * 4


def test_directory_listing_is_released_without_a_cyclic_gc_pass(tmp_path, monkeypatch):
    class Target(str):
        pass

    roots = [tmp_path / f"inc-{i}" for i in range(8)]
    for root in roots:
        nested = root / "sub"
        nested.mkdir(parents=True)
        (nested / "link.h").symlink_to("absent.h")
    readlink = os.readlink
    targets = []

    def observe(path, *args, **kwargs):
        value = readlink(path, *args, **kwargs)
        if Path(path).name == "link.h":
            # A digest-only loop may still reference the immediately preceding
            # root, but it should have released all earlier listings.
            assert sum(target() is not None for target in targets) <= 1
            value = Target(value)
            targets.append(weakref.ref(value))
        return value

    monkeypatch.setattr(os, "readlink", observe)
    enabled = gc.isenabled()
    gc.disable()
    try:
        listing = identity._search_membership([roots[0]])
        assert listing[str(roots[0])][1][-1] == ("sub/link.h", "absent.h")
        assert targets[-1]() is not None
        del listing
        assert targets[-1]() is None
        snapshot = identity.search_directories_snapshot(roots)
        assert identity.InputValidator().directories(roots) == snapshot
        assert len(targets) == 1 + 2 * len(roots)
        assert all(target() is None for target in targets)
    finally:
        if enabled:
            gc.enable()


@pytest.mark.parametrize("layout", ["outside", "excluded", "ignored", "alias", "broken"])
def test_absence_checks_cover_names_hidden_from_the_search_receipt(tmp_path, layout):
    src = tmp_path / "include"
    excluded = src / "excluded"
    excluded.mkdir(parents=True)
    base = {
        "outside": tmp_path / "include-other",
        "excluded": excluded,
        "ignored": src / ".git",
        "alias": src,
        "broken": tmp_path / "other",
    }[layout]
    base.mkdir(exist_ok=True)
    paths = [base / f"branch-{i}" / "missing.h" for i in range(100)]
    receipt = _receipt(src, excludes=(excluded,))
    job = _job(tmp_path, {"active": receipt}, paths)
    assert job._namespace_current()
    target = paths[-1]
    if layout == "alias":
        (excluded / target.name).touch()
        target.parent.symlink_to(excluded, target_is_directory=True)
    else:
        target.parent.mkdir()
        assert job._namespace_current()  # An empty parent is not a new lookup.
        if layout == "broken":
            target.symlink_to(tmp_path / "no-target")
        else:
            target.touch()
    assert _receipt(src, excludes=(excluded,)) == receipt
    assert not job._namespace_current()


def test_existing_and_aliased_inputs_keep_exact_physical_checks(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    second.mkdir()
    link = tmp_path / "alias"
    link.symlink_to(first)
    present = first / "exists.h"
    present.touch()
    paths = [first / f"missing-{i}" for i in range(50)] + [present, link / "missing.h"]
    job = _job(tmp_path, {"active": _receipt(src)}, paths)
    assert job._namespace_current()
    link.unlink()
    link.symlink_to(second)
    assert not job._namespace_current()  # Still absent, different physical path.
    link.unlink()
    link.symlink_to(first)
    assert job._namespace_current()
    present.rename(first / "old.h")
    present.touch()
    assert not job._namespace_current()


def test_writer_boundary_does_not_reuse_an_outer_read_pass(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    paths = [tmp_path / f"missing-{i}.h" for i in range(20)]
    job = _job(tmp_path, {"active": _receipt(src)}, paths)
    with identity.validation_pass_cache():
        assert job._namespace_current()
        paths[0].touch()
        assert not job._namespace_current()
        paths[0].unlink()
        assert job._namespace_current()


def test_many_siblings_recheck_only_the_changed_missing_branch(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    paths = [other / f"branch-{i}" / "lookup.h" for i in range(100)]
    paths.append(other / "branch-0" / "second.h")
    for i in range(len(paths) + 1):
        (other / f"other-{i}").touch()
    job = _job(tmp_path, {"active": _receipt(src)}, paths)
    exact = identity._lookup_path_state
    probes = []

    def counted(path):
        probes.append(path)
        return exact(path)

    monkeypatch.setattr(identity, "_lookup_path_state", counted)
    assert job._namespace_current()
    assert not probes
    paths[0].parent.mkdir()
    assert job._namespace_current()
    assert set(probes) == {paths[0], paths[-1]}
    paths[-1].touch()
    assert not job._namespace_current()


def test_unavailable_listing_falls_back_to_exact_lookups(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    paths = [tmp_path / f"missing-{i}" for i in range(10)]
    job = _job(tmp_path, {"active": _receipt(src)}, paths)
    scandir = os.scandir

    def unavailable(directory):
        if directory == tmp_path:
            raise PermissionError("directory listing unavailable")
        return scandir(directory)

    monkeypatch.setattr(os, "scandir", unavailable)
    assert job._namespace_current()
    paths[-1].touch()
    assert not job._namespace_current()


def test_scattered_absences_and_new_parents_avoid_full_resolution(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    sparse = [tmp_path / f"d{i}" / "missing.h" for i in range(128)]
    for path in sparse:
        path.parent.mkdir()
    parent = tmp_path / "missing" / "new"
    siblings = [parent / f"name-{i}.h" for i in range(256)]
    probes = []
    original = identity._lookup_path_state

    def counted(path):
        probes.append(path)
        return original(path)

    monkeypatch.setattr(identity, "_lookup_path_state", counted)
    job = _job(tmp_path, {"active": _receipt(src)}, sparse + siblings)
    parent.mkdir(parents=True)
    assert job._namespace_current()
    assert not probes
    siblings[-1].touch()
    assert not job._namespace_current()
    siblings[-1].unlink()
    assert job._namespace_current()
    sparse[-1].touch()
    assert not job._namespace_current()
    sparse[-1].unlink()
    # An existing parent changes to a link while the leaf remains absent.
    parent.rmdir()
    parent.symlink_to(src)
    assert not job._namespace_current()
    parent.unlink()
    assert job._namespace_current()
    sparse[0].parent.rmdir()
    sparse[0].parent.symlink_to(src)
    assert not job._namespace_current()


def test_new_missing_branch_keeps_leaf_queries_and_exact_fallback(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    parent = tmp_path / "new"
    paths = [parent / f"name-{i}.h" for i in range(10)]
    job = _job(tmp_path, {"active": _receipt(src)}, paths)
    with_leaf = _job(tmp_path, {"active": _receipt(src)}, [*paths, parent])
    parent.mkdir()
    assert job._namespace_current()
    assert not with_leaf._namespace_current()
    scandir = os.scandir

    def unavailable(path):
        if Path(path) == parent:
            raise PermissionError("directory listing unavailable")
        return scandir(path)

    monkeypatch.setattr(os, "scandir", unavailable)
    assert job._namespace_current()
    paths[2].symlink_to("absent.h")
    assert not job._namespace_current()


def test_output_checks_cover_indirect_inputs_and_new_hard_links(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    target = tmp_path / "input"
    target.touch()
    indirect = tmp_path / "alias"
    indirect.symlink_to(target)
    missing = tmp_path / "missing" / "input"
    job = _job(tmp_path, {0: _receipt(src)}, [], protected=[indirect, missing])
    alias = tmp_path / "same"
    alias.hardlink_to(target)
    with pytest.raises(ValueError, match="input_overlap"):
        job._declare(alias)
    with pytest.raises(ValueError, match="input_overlap"):
        job._declare(target)
    output = tmp_path / "output"
    job._declare(output)
    output.touch()
    assert job._namespace_current()
    target.unlink()
    target.hardlink_to(output)
    assert not job._namespace_current()
    target.unlink()
    target.touch()
    assert job._namespace_current()
    missing.parent.mkdir()
    missing.hardlink_to(output)
    assert not job._namespace_current()


def test_replaced_protected_input_is_rechecked_before_declaring_a_hard_link(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    protected, output = tmp_path / "p", tmp_path / "o"
    protected.touch()
    output.touch()
    job = _job(tmp_path, {0: _receipt(source)}, [], protected=[protected])
    protected.unlink()
    protected.hardlink_to(output)
    with pytest.raises(ValueError, match="input_overlap"):
        job._declare(output)
    assert not job._namespace_current()


def test_protected_link_replacement_stops_the_first_database_open(tmp_path, monkeypatch):
    from zscope.orchestration.jobs import store

    src = tmp_path / "src"
    src.mkdir()
    source = tmp_path / "input"
    source.touch()
    job = _job(tmp_path, {0: _receipt(src)}, [], protected=[source])
    job._issued = lambda: None
    job._input_revision = ""
    job._store_path = tmp_path / "jobs.db"
    sidecar = tmp_path / "jobs.db-wal"
    job._declare(sidecar)
    source.unlink()
    source.symlink_to(sidecar)
    monkeypatch.setattr(store, "JobStore", lambda path: pytest.fail("opened changed namespace"))
    with pytest.raises(ValueError, match="changed_before_binding"):
        job.capture_binding()
    assert not sidecar.exists()


@pytest.fixture
def local_journal(tmp_path):
    journal = directory_changes.DirectoryJournal.open()
    if journal is None:
        pytest.skip("Linux notifications unavailable")
    try:
        journal.watch_directory(str(tmp_path))
        if not journal.active:
            pytest.skip("filesystem does not support local change tracking")
        yield journal
    finally:
        journal.close()


def _publish_results(job, count):
    folder = job._run_dir / "instance-results"
    if not folder.exists():
        job._declare(folder, directory=True)
        folder.mkdir()
        job._namespace.seal_created_directories()
    paths = []
    for i in range(count):
        assert job._namespace_current()
        target = folder / f"item-{i}.json"
        job._declare(target)
        temporary = folder / f".tmp-{i}"
        temporary.write_text("{}", encoding="utf-8")
        target.hardlink_to(temporary)
        temporary.unlink()
        assert job._namespace_current()
        paths.append(target)
    return paths


def test_continuous_writes_only_recheck_changed_outputs(tmp_path, monkeypatch, local_journal):
    src = tmp_path / "src"
    src.mkdir()
    job = _job(tmp_path, {0: _receipt(src)}, [])
    results = job._run_dir / "instance-results"
    calls = Counter()
    scandir, read = os.scandir, identity._ValidationPassCache.output_stat

    def counted(directory):
        if str(directory) == str(results):
            calls["walk"] += 1
        return scandir(directory)

    def observed(cache, path):
        if path.parent == results and path not in cache.output_stats:
            calls[path] += 1
        return read(cache, path)

    monkeypatch.setattr(os, "scandir", counted)
    monkeypatch.setattr(identity._ValidationPassCache, "output_stat", observed)
    paths = _publish_results(job, 96)
    assert job._namespace._footprint is not None
    assert calls["walk"] <= 32
    assert all(calls[path] == 1 for path in paths[16:])
    calls.clear()
    assert job._namespace_current()
    assert not calls
    # Attribute changes made via an external hard link require a fresh check.
    alias = tmp_path / "external"
    alias.hardlink_to(paths[-1])
    assert job._namespace_current()
    calls.clear()
    alias.chmod(0o600)
    assert job._namespace_current()
    assert calls[paths[-1]] == 1
    assert not calls["walk"]
    hidden = results / ".unexpected"
    hidden.touch()
    assert not job._namespace_current()
    assert not job._namespace_current()
    hidden.unlink()
    assert job._namespace_current()
    # The old inode survives through the external link.
    replacement = tmp_path / "new"
    replacement.touch()
    replacement.replace(paths[-1])
    assert job._namespace_current()
    paths[-1].unlink()
    paths[-1].symlink_to(alias)
    assert not job._namespace_current()


def test_watched_outputs_preserve_old_members_and_recheck_input_targets(tmp_path, local_journal):
    src = tmp_path / "src"
    src.mkdir()
    initial = tmp_path / "run" / "old.json"
    initial.parent.mkdir()
    initial.touch()
    target, alias = tmp_path / "input", tmp_path / "alias"
    target.touch()
    alias.symlink_to(target)
    job = _job(tmp_path, {0: _receipt(src)}, [], protected=[alias])
    paths = _publish_results(job, 20)
    assert job._namespace._footprint is not None
    target.unlink()
    target.hardlink_to(paths[0])
    assert not job._namespace_current()
    target.unlink()
    target.touch()
    assert job._namespace_current()
    initial.unlink()
    assert not job._namespace_current()
    initial.touch()
    assert job._namespace_current()
    other = job._run_dir / "another"
    job._declare(other, directory=True)
    other.mkdir()
    job._namespace.seal_created_directories()
    assert job._namespace_current()
    (other / "unregistered").touch()
    assert not job._namespace_current()


@pytest.mark.parametrize("reason", ["overflow", "short-read", "error", "mount", "fork"])
def test_lost_observation_forces_full_footprint(tmp_path, monkeypatch, local_journal, reason):
    src = tmp_path / "src"
    src.mkdir()
    job = _job(tmp_path, {0: _receipt(src)}, [])
    paths = _publish_results(job, 18)
    journal = job._namespace._footprint.journal
    (paths[0].parent / "unexpected").touch()
    read = os.read

    def interrupted(fd, size):
        if fd != journal._fd:
            return read(fd, size)
        if reason == "overflow":
            return directory_changes._EVENT.pack(-1, directory_changes._Q_OVERFLOW, 0, 0)
        if reason == "short-read":
            return b"partial"
        raise OSError("lost notifications")

    if reason == "fork":
        journal._pid -= 1
    elif reason == "mount":
        journal._mounts += b"changed"
    else:
        monkeypatch.setattr(os, "read", interrupted)
    assert not job._namespace_current()
    assert not journal.active
    assert not job._namespace_current()


def test_unavailable_journal_preserves_full_checks(tmp_path, monkeypatch):
    monkeypatch.setattr(directory_changes.DirectoryJournal, "open", lambda: None)
    src = tmp_path / "src"
    src.mkdir()
    job = _job(tmp_path, {0: _receipt(src)}, [])
    job._namespace._watch_search = True
    paths = _publish_results(job, 32)
    assert job._namespace._search is job._namespace._footprint is None
    unexpected = src / "added.h"
    unexpected.touch()
    assert not job._namespace_current()
    unexpected.unlink()
    assert job._namespace_current()
    (paths[0].parent / "unowned").touch()
    assert not job._namespace_current()


@pytest.mark.parametrize("kind", ["writer", "sql_writer"])
def test_writer_rechecks_both_sides_after_a_successful_warmup(tmp_path, local_journal, kind):
    src = tmp_path / "include"
    src.mkdir()
    job = _job(tmp_path, {0: _receipt(src)}, [])
    job._namespace._watch_search = True
    paths = _publish_results(job, 20)
    job._lock = threading.RLock()
    job._writer_frames = {}
    job.binding = nullcontext
    job.require_current = lambda builds=None: None
    writer = getattr(job, kind)
    assert job._namespace._search is not None and job._namespace._footprint is not None
    with identity.validation_pass_cache():
        with writer():
            pass
        unexpected = src / "added.h"
        unexpected.touch()
        with pytest.raises(ValueError, match="namespace_not_current"):
            with writer():
                pytest.fail("published after input change")
        unexpected.unlink()
        with pytest.raises(ValueError, match="changed_unowned_namespace"):
            with writer():
                (paths[0].parent / "unexpected").touch()
        assert not job._writer_frames
        assert not job._namespace_current()


def test_watch_quota_exhaustion_falls_back_without_partial_coverage(
    tmp_path, monkeypatch, local_journal
):
    src = tmp_path / "src"
    sub = src / "sub"
    sub.mkdir(parents=True)
    monkeypatch.setattr(directory_changes, "_MAX_WATCHES", 1)
    job = _job(tmp_path, {0: _receipt(src)}, [])
    job._namespace._watch_search = True
    paths = _publish_results(job, 18)
    assert job._namespace._search is job._namespace._footprint is None
    (sub / "new").touch()
    assert not job._namespace_current()
    (sub / "new").unlink()
    assert job._namespace_current()
    (paths[0].parent / "unowned").touch()
    assert not job._namespace_current()


def test_stable_search_skips_enumeration_and_checks_each_boundary(
    tmp_path, monkeypatch, local_journal
):
    src = tmp_path / "src"
    src.mkdir()
    nested = src / "sub"
    nested.mkdir()
    for i in range(4096):
        (nested / f"header-{i}.h").touch()
    missing = tmp_path / "absent"
    nav = tmp_path / "navigation"
    nav.mkdir()
    job = _job(tmp_path, {0: _receipt(src, missing)}, [], navigation={1: _receipt(nav)})
    calls = Counter()
    scandir = os.scandir

    def counted(path):
        calls[str(path)] += 1
        return scandir(path)

    monkeypatch.setattr(os, "scandir", counted)
    assert job._namespace_current()
    assert calls[str(nested)] == 1
    assert job._namespace._search is not None
    assert job._namespace_current()
    assert job._views[0].current(job._views[0].raw)
    assert calls[str(nested)] == 1
    (nav / "navigation.h").touch()
    assert not job._navigation_views[1].current(job._navigation_views[1].raw)
    assert job._namespace_current()
    missing.mkdir()
    assert not job._namespace_current()
    missing.rmdir()
    assert job._namespace_current()
    old = nested.stat()
    with identity.validation_pass_cache():
        assert job._namespace_current()
        (nested / "new.h").touch()
        os.utime(nested, ns=(old.st_atime_ns, old.st_mtime_ns))
        assert not job._namespace_current()
    assert not job._namespace_current()
    (nested / "new.h").unlink()
    assert job._namespace_current()
    journal = job._namespace._search.journal
    job._namespace.close()
    assert not journal.active
    (nested / "header-1.h").unlink()
    assert not job._namespace_current()


def test_watched_search_rechecks_external_links_and_excludes(tmp_path, local_journal):
    src = tmp_path / "src"
    src.mkdir()
    target = tmp_path / "external"
    target.mkdir()
    alias = tmp_path / "exclude"
    alias.symlink_to(target)
    (src / "link").symlink_to(target)
    job = _job(tmp_path, {0: _receipt(src, excludes=[alias])}, [])
    job._namespace._watch_search = True
    assert job._namespace_current()
    assert job._namespace._search is not None
    target.rmdir()
    target.touch()
    assert not job._namespace_current()
    target.unlink()
    target.mkdir()
    assert job._namespace_current()
    alias.unlink()
    alias.symlink_to(tmp_path / "other")
    assert not job._namespace_current()


def test_results_inside_search_root_do_not_rewalk_inputs(tmp_path, monkeypatch, local_journal):
    root = tmp_path / "project"
    src = root / "include"
    src.mkdir(parents=True)
    header = src / "old.h"
    header.touch()
    run = root / "run"
    run.mkdir()
    original = run / "original"
    original.touch()
    job = _job(root, {0: _receipt(root)}, [])
    job._namespace._watch_search = True
    scandir = os.scandir
    counts = Counter()

    def counted(path):
        counts[str(path)] += 1
        return scandir(path)

    monkeypatch.setattr(os, "scandir", counted)
    paths = _publish_results(job, 40)
    assert counts[str(src)] == 1
    assert job._namespace._search is not None
    assert job._namespace._footprint is not None
    # A declared name that was part of the receipt cannot be removed.
    job._declare(original)
    original.unlink()
    assert not job._namespace_current()
    original.touch()
    assert job._namespace_current()
    # New names in either the run tree or a sibling search directory count.
    unexpected = paths[0].parent / "unregistered"
    unexpected.touch()
    assert not job._namespace_current()
    unexpected.unlink()
    assert job._namespace_current()
    (src / "new.h").touch()
    assert not job._namespace_current()


def test_late_private_root_checks_excluded_lookup_before_warming(
    tmp_path, monkeypatch, local_journal
):
    first, private = tmp_path / "first", tmp_path / "private"
    first.mkdir()
    private.mkdir()
    paths = [private / f"hidden-{i}.h" for i in range(80)]
    job = _job(tmp_path, {0: _receipt(first), 1: _receipt(private, excludes=paths)}, paths)
    job._namespace._watch_search = True
    start = directory_changes.DirectoryJournal.watch_directory

    def create_before_watch(journal, path):
        if path == str(private):
            paths[-1].touch()
        start(journal, path)

    with monkeypatch.context() as patch:
        patch.setattr(directory_changes.DirectoryJournal, "watch_directory", create_before_watch)
        assert not job._namespace_current()
    paths[-1].unlink()
    assert job._namespace_current()
    assert str(private) in job._namespace._search.clean_absences
    assert job._namespace_current()
    paths[0].symlink_to("unknown-target")
    assert not job._namespace_current()


def test_shared_parent_observations_are_scoped_to_one_pass(tmp_path, monkeypatch):
    parent = tmp_path / "parent"
    parent.mkdir()
    files = [parent / f"input-{i}" for i in range(100)]
    for path in files[::2]:
        path.touch()
    reference = [identity._physical_chain(path) for path in files]
    lstat = Path.lstat
    calls = Counter()

    def counted(path, *args, **kwargs):
        calls[path] += 1
        return lstat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "lstat", counted)
    with identity.validation_pass_cache(fresh=True) as cache:
        assert [cache.physical_chain(path) for path in files] == reference
        assert max(calls.values()) == 1
    parent.rename(tmp_path / "old")
    parent.mkdir()
    with identity.validation_pass_cache(fresh=True) as cache:
        assert cache.physical_chain(files[1]) != reference[1]
    assert calls[parent] == 2


def test_input_aliases_and_declared_directory_conflicts_remain_blocked(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    original = src / "input.h"
    original.touch()
    alias = tmp_path / "output"
    alias.hardlink_to(original)
    pending = tmp_path / "pending"
    job = _job(tmp_path, {"a": _receipt(src)}, [pending], protected=[original])
    with pytest.raises(ValueError, match="input_overlap"):
        job._declare(alias)
    with pytest.raises(ValueError, match="lookup_conflict"):
        job._declare(pending)
    output = tmp_path / "owned"
    job._declare(output, directory=True)
    with pytest.raises(ValueError, match="redeclared_kind"):
        job._declare(output)
    output.mkdir()
    assert not job._namespace_current()
    job._namespace.seal_created_directories()
    assert job._namespace_current()
    output.rename(tmp_path / "moved")
    output.mkdir()
    assert not job._namespace_current()


def test_temporary_paths_match_components_and_exact_report_parent(tmp_path):
    root = tmp_path / "out"
    reports = (tmp_path / "report.json", tmp_path / "report.md")
    clear = [tmp_path / "out-other" / "file", tmp_path / "sibling" / ".report-x.tmp"]
    namespace = identity._RuntimeNamespace(clear, ())
    namespace.check_temporary_paths({root: "result"}, reports)
    for name in (root, root / "sub" / "file"):
        with pytest.raises(ValueError, match="result_directory_overlap"):
            identity._RuntimeNamespace((), [name]).check_temporary_paths({root: "result"}, reports)
    with pytest.raises(ValueError, match="report_temporary_overlap"):
        identity._RuntimeNamespace([tmp_path / ".report-x.tmp"], ()).check_temporary_paths(
            {root: "result"}, reports
        )


def test_distinct_native_search_receipts_share_one_bound_job(project, monkeypatch):
    from test_scan_session_jobs import _bind_job_env, _job_store, _run_dir
    from zscope.config.function_entry import FunctionEntry
    from zscope.orchestration.entry_instances import plan_entry_instances
    from zscope.orchestration.jobs.scheduler_hook import session_job_context_from_env

    backend, root, cdb = project
    _bind_job_env(monkeypatch, root, _job_store(root))
    run = _run_dir(root)
    run.mkdir(parents=True, exist_ok=True)
    rows = json.loads(cdb.read_text())
    for i, row in enumerate(rows):
        inc = root / f"include{i}"
        inc.mkdir()
        row["arguments"][1:1] = ["-I", str(inc)]
    cdb.write_text(json.dumps(rows))
    assert build(project)
    index = CodeIndex(root, cdb, backend=backend, indexing_config=SimpleNamespace(backend="clang"))
    plan = plan_entry_instances(
        index,
        [FunctionEntry("use", file_path="a.c"), FunctionEntry("other", file_path="b.c")],
        compile_commands_path=cdb,
    )
    assert len(plan.instances) == 2
    report = root / "report.json"
    job = index._prepare_job_runtime_outputs(
        context=session_job_context_from_env(),
        plan=plan,
        queue_path=run / ("work-queue.db." + "5" * 32),
        report_paths=(report,),
    )
    assert len(job._all_namespace_views) == 2
    assert all(view.namespace is job._namespace for view in job._all_namespace_views)
    assert job._namespace_current()
    report.write_text("{}")
    assert job._namespace_current()
    new_header = root / "include1" / "shared.h"
    assert new_header in job._candidates
    new_header.touch()
    assert not job._namespace_current()


def test_native_batch_reuses_overlapping_searches_and_detects_new_header(
    project, monkeypatch, record_property
):
    from zscope.retrieval.build_context import context_input_status, input_validation_pass

    backend, root, cdb = project
    shared = root / "headers" / "shared"
    shared.mkdir(parents=True)
    (shared / "one.h").write_text("#define VALUE 42\n")
    jobs = []
    for i in range(12):
        private = shared.parent / f"own-{i}"
        private.mkdir()
        source = root / f"unit-{i}.c"
        source.write_text(
            "#include <one.h>\n#if __has_include(<optional.h>)\n#include <optional.h>\n#endif\n"
            f"int sample{i}(void) {{ return VALUE; }}\n"
        )
        includes = [arg for path in (private, shared, root) for arg in ("-I", str(path))]
        jobs.append(
            {
                "file": str(source),
                "directory": str(root),
                "arguments": ["clang", "-nostdinc", *includes, "-c", str(source)],
            }
        )
    cdb.write_text(json.dumps(jobs))
    assert build(project)
    contexts = backend.db.get_build_contexts()
    assert len(contexts) == len(jobs)
    roots = [path for row in contexts for path in row["search_directories"]]
    assert len(roots) > len(set(roots))
    walks, probes = Counter(), Counter()
    original_walk, original_stat = identity._walk_membership_root, Path.stat

    def count_walk(directory, *args):
        walks[str(directory)] += 1
        return original_walk(directory, *args)

    def count_stat(path, *args, **kwargs):
        if path.name == "optional.h":
            probes[path] += 1
        return original_stat(path, *args, **kwargs)

    with monkeypatch.context() as patch, input_validation_pass():
        patch.setattr(identity, "_walk_membership_root", count_walk)
        patch.setattr(Path, "stat", count_stat)
        assert all(context_input_status(row) == "current" for row in contexts)
    assert walks == Counter(set(roots))
    assert probes and max(probes.values()) == 1
    record_property(
        "native_directory_work",
        json.dumps(
            {
                "root_references": len(roots),
                "walks": sum(walks.values()),
                "exclude_sets": len({tuple(row["search_excludes"]) for row in contexts}),
                "probe_paths": len(probes),
                "probe_stats": sum(probes.values()),
            }
        ),
    )
    (shared / "optional.h").touch()
    with input_validation_pass():
        assert all(context_input_status(row) != "current" for row in contexts)


def test_lookup_union_only_joins_new_names_and_rechecks_each_context(tmp_path, monkeypatch):
    for key in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH"):
        monkeypatch.delenv(key, raising=False)
    source = tmp_path / "unit.c"
    source.touch()
    dirs = [tmp_path / f"include-{i}" for i in range(6)]
    for directory in dirs:
        directory.mkdir()
    target = dirs[0] / "optional.h"
    target.touch()

    def row(roots, name, found=False):
        query = {
            "angled": True,
            "including_file": str(source),
            "found": found,
            "name": name,
            "target_file": str(target) if found else "",
        }
        return {
            "tool": {"capability": {"include_lookup_version": 1}},
            "command": {"directory": str(tmp_path), "arguments": []},
            "dependencies": {str(source): identity.file_digest(source)},
            "include_lookups": {
                "version": "zscope.include-lookups.v1",
                "complete": True,
                "unsupported_reasons": [],
                "resource_directory": str(tmp_path),
                "queries": [],
                "probe_lookups": [{**query, "operator": "__has_include"}],
                "search_directories": [
                    {
                        "path": str(d),
                        "classification": "angled",
                        "framework": False,
                        "header_map": False,
                    }
                    for d in roots
                ],
                "configured_directories": [],
            },
            "include_probes": {
                "version": "zscope.include-probes.v1",
                "search_directories": list(map(str, roots)),
                "queries": [query],
            },
        }

    examples = [
        row(dirs[:4], "optional.h", True),
        row(dirs, "optional.h", True),
        row(dirs[2:], "other.h"),
    ]
    expected = [identity._runtime_lookup_candidates(ctx) for ctx in examples]
    counts = Counter()
    join = Path.__truediv__

    def record(path, name):
        if name in {"optional.h", "other.h"}:
            counts[path, name] += 1
        return join(path, name)

    collection = identity._RuntimeLookupPaths()
    with monkeypatch.context() as patch:
        patch.setattr(Path, "__truediv__", record)
        for ctx in examples * 3:
            collection.add(ctx)
    assert collection.paths == set().union(*expected)
    assert len(counts) == len(collection.paths) and max(counts.values()) == 1
    caches = {}
    for ctx, paths in zip(examples, expected):
        assert identity._runtime_lookup_candidates(ctx, path_caches=caches) == paths
    # This target belongs to a previous context, not the new root set.
    with pytest.raises(ValueError, match="lookup_unverifiable"):
        collection.add(row(dirs[1:], "optional.h", True))


def test_bulk_probe_sets_share_history_without_hiding_new_roots_or_failed_checks(tmp_path):
    roots = [tmp_path / f"dir-{i}" for i in range(20)]
    for root in roots:
        root.mkdir()
    source = tmp_path / "file.c"
    source.touch()
    names = [f"header-{i}.h" for i in range(30)]

    def probe(dirs, queries, *, angled=True):
        return identity.include_probes_current(
            {
                "version": "zscope.include-probes.v1",
                "search_directories": list(map(str, dirs)),
                "queries": [
                    {
                        "including_file": str(source),
                        "angled": angled,
                        "name": name,
                        "found": False,
                        "target_file": "",
                    }
                    for name in queries
                ],
            }
        )

    (roots[-1] / names[9]).touch()
    (tmp_path / names[8]).touch()
    with identity.validation_pass_cache() as cache:
        assert probe(roots[:-1], names)
        assert len({id(group) for group in cache.negative_probes._known.values()}) == 1
        assert probe(roots[:-1], names + ["more.h"])
        assert len({id(group) for group in cache.negative_probes._known.values()}) == 1
        assert probe(roots[:-1], names[::-1])
        assert not probe(roots, names)
        assert not probe(roots, [names[9]])
        assert not probe(roots[:-1], names, angled=False)
        assert probe(roots[:-1], names)
        assert not probe(roots[:-1], [str(tmp_path / names[8])])
