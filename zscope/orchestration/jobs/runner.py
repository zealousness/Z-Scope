"""Scan command construction and bounded process-group termination.

The default runner executes the existing product CLI as a child process of
the owner.  The owner never accepts argv from the network: the command is
built by the service from the saved config path and persisted in the run
directory as ``launch.json`` before the owner starts.
"""

from __future__ import annotations

import os
import signal
import sys
import time
from pathlib import Path, PureWindowsPath
from typing import Any, Callable, Dict, List, Optional

from .identity import read_process_start_ticks
from .models import JobError, LAUNCH_SCHEMA_VERSION

ScanCommandBuilder = Callable[[Path, Optional[str], str], List[str]]


def scan_options(
    root: Path,
    *,
    diff_base: str | None = None,
    diff_head: str | None = None,
    diff_paths: list[str] | None = None,
    maintain: bool = False,
) -> dict[str, Any]:
    def invalid(message: str) -> None:
        raise JobError("invalid_request", message, status_code=400)

    if not isinstance(maintain, bool):
        invalid("maintain must be a boolean")
    if diff_base is None and (diff_head is not None or diff_paths is not None):
        invalid("diff_head and diff_paths require diff_base")
    if maintain and diff_base is not None:
        invalid("maintain and diff_base are mutually exclusive")
    if diff_base is None:
        return {"maintain": True} if maintain else {}
    for ref in (diff_base, diff_head if diff_head is not None else "HEAD"):
        if (
            not isinstance(ref, str)
            or not ref.strip()
            or ref.startswith("-")
            or any(ord(c) < 32 for c in ref)
        ):
            invalid("Invalid Git ref")
    result: dict[str, Any] = {"diff_base": diff_base, "diff_head": diff_head or "HEAD"}
    if diff_paths is not None:
        if not isinstance(diff_paths, list):
            invalid("diff_paths must be an array")
        paths = []
        for raw in diff_paths:
            if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
                invalid("Invalid diff path")
            path = Path(raw.replace("\\", "/"))
            if (
                path.is_absolute()
                or PureWindowsPath(raw).drive
                or ".." in path.parts
                or not (root / path).resolve().is_relative_to(root.resolve())
            ):
                invalid("diff_paths must be project-relative")
            paths.append(path.as_posix())
        if paths:
            result["diff_paths"] = list(dict.fromkeys(paths))
    return result


def scan_argv(options: dict[str, Any]) -> list[str]:
    if options.get("maintain"):
        return ["--maintain"]
    if not options.get("diff_base"):
        return []
    args = ["--diff-base", options["diff_base"], "--diff-head", options["diff_head"]]
    for path in options.get("diff_paths", []):
        args.extend(["--diff-path", path])
    return args


def build_cli_command(
    config_path: Path,
    scan_depth: Optional[str],
    python_executable: str,
    *,
    diff_base: str | None = None,
    diff_head: str | None = None,
    diff_paths: list[str] | None = None,
    maintain: bool = False,
) -> List[str]:
    """Default scan command: the existing single entry point ``zscope`` CLI."""

    command = [python_executable, "-m", "zscope.cli.cli", "-c", str(config_path)]
    if scan_depth:
        command += ["--scan-depth", scan_depth]
    return command + scan_argv(
        scan_options(
            config_path.parent,
            diff_base=diff_base,
            diff_head=diff_head,
            diff_paths=diff_paths,
            maintain=maintain,
        )
    )


def write_launch_file(
    path: Path,
    *,
    job_id: str,
    run_id: str,
    owner_token: str,
    argv: List[str],
    cwd: str,
    report_candidates: List[str],
    stop_at_epoch: Optional[float],
    resolved_stop_time: Optional[str],
    expected_input_revision: Optional[str] = None,
    static_only: bool = False,
) -> None:
    import json

    payload: Dict[str, Any] = {
        "schema": LAUNCH_SCHEMA_VERSION,
        "job_id": job_id,
        "run_id": run_id,
        "owner_token": owner_token,
        "argv": list(argv),
        "cwd": cwd,
        "report_candidates": list(report_candidates),
        "stop_at_epoch": stop_at_epoch,
        "resolved_stop_time": resolved_stop_time,
    }
    if static_only:
        payload["static_only"] = True
    if expected_input_revision is not None:
        payload["expected_input_revision"] = expected_input_revision
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def scanner_group_present(pid: int, start_ticks: Optional[int]) -> bool:
    """Follow an already verified scanner group even after its leader exits."""
    if os.name != "posix" or pid <= 1 or start_ticks is None:
        return False
    try:
        os.killpg(pid, 0)
    except OSError:
        return False
    # A surviving group reserves its PGID. If the number has been recycled
    # for a new leader, this is no longer our group.
    return read_process_start_ticks(pid) in (None, start_ticks)


def terminate_process_group(
    process: Any,
    *,
    grace_seconds: float = 10.0,
    poll_interval: float = 0.1,
    start_ticks: Optional[int] = None,
) -> str:
    """SIGTERM then SIGKILL the *scanner's own* process group, bounded.

    The scanner was spawned with ``start_new_session=True`` so its PGID equals
    its PID and every child it spawned belongs to that group.  Returns a short
    outcome label for events: ``already_exited``, ``terminated`` or ``killed``.
    """

    pid = int(process.pid)
    if process.poll() is not None:
        if not scanner_group_present(pid, start_ticks):
            return "already_exited"
    elif start_ticks is None:
        start_ticks = read_process_start_ticks(pid)
    group_signalled = False
    try:
        os.killpg(pid, signal.SIGTERM)
        group_signalled = True
    except (ProcessLookupError, PermissionError, OSError):
        try:
            process.terminate()
        except OSError:
            pass
    deadline = time.monotonic() + max(0.0, grace_seconds)
    while time.monotonic() < deadline:
        if process.poll() is not None:
            # The group leader can exit while a worker ignores SIGTERM.
            # Only follow the group we actually signalled, never a bare PID.
            if not group_signalled or not scanner_group_present(pid, start_ticks):
                return "terminated"
        time.sleep(poll_interval)
    if process.poll() is not None and not scanner_group_present(pid, start_ticks):
        return "terminated"
    try:
        if group_signalled:
            os.killpg(pid, signal.SIGKILL)
        else:
            process.kill()
    except (ProcessLookupError, PermissionError, OSError):
        try:
            process.kill()
        except OSError:
            pass
    try:
        process.wait(timeout=max(1.0, grace_seconds))
    except Exception:
        pass
    return "killed"
