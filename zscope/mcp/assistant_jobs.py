"""Compact project history and failure guidance for the assistant MCP."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..orchestration.jobs.models import JOB_STATUSES
from .jobs_adapter import McpJobsAdapter

_SUMMARY_FIELDS = (
    "job_id",
    "run_id",
    "revision",
    "status",
    "scan_mode",
    "phase",
    "created_at",
    "started_at",
    "updated_at",
    "resolved_stop_time",
)
_REASONS = {
    "owner_lost": "后台进程已失联，没有记录最终结果。",
    "owner_crashed": "后台进程异常退出。",
    "owner_spawn_failed": "无法启动后台进程。",
    "scanner_spawn_failed": "无法启动扫描进程。",
    "launch_invalid": "作业启动信息无效。",
    "working_directory_missing": "启动时找不到作业的工作目录。",
    "schedule_input_changed": "预约后工程输入发生变化，本次未启动扫描。",
    "store_unavailable": "无法访问作业库。",
    "store_conflict": "作业状态更新发生冲突。",
    "stop_window_closed": "扫描启动前执行窗口已结束。",
    "stop_window_reached": "执行窗口已结束，扫描尚未完成。",
    "scan_incomplete": "扫描结束，但仍有未完成或失败的工作。",
}
_FALLBACK = {
    "failed": "扫描失败，作业记录未提供具体原因。",
    "lost": _REASONS["owner_lost"],
    "partial": "扫描尚未完成。",
}


def _reason(job: dict[str, Any]) -> str:
    error = job.get("error") or {}
    code = error.get("code")
    if code in _REASONS:
        return _REASONS[code]
    message = " ".join((error.get("message") or "").split())
    if match := re.fullmatch(r"scanner exited with code (-?\d+)", message):
        return f"扫描进程异常退出，退出码为 {match[1]}。"
    if message:
        return message if len(message) <= 200 else message[:199] + "…"
    return _FALLBACK[job["status"]]


def _summary(job: dict[str, Any]) -> dict[str, Any]:
    row = {key: job.get(key) for key in _SUMMARY_FIELDS}
    row["report_available"] = bool((job.get("report") or {}).get("available"))
    if job["status"] in _FALLBACK:
        row["error_code"] = (job.get("error") or {}).get("code")
        row["failure_reason"] = _reason(job)
    return row


def list_jobs(
    path: Path, args: dict[str, Any], *, adapter: McpJobsAdapter | None = None
) -> dict[str, Any]:
    """Page the shared adapter's project list without opening individual logs."""
    status = args.get("status")
    if "status" in args and status not in JOB_STATUSES:
        raise ValueError("status must be one of " + ", ".join(JOB_STATUSES))
    limit, offset = args.get("limit", 20), args.get("offset", 0)
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100")
    if offset < 0:
        raise ValueError("offset must be non-negative")
    jobs_adapter = adapter if adapter is not None else McpJobsAdapter(path)
    result = jobs_adapter.list_summaries(status=status, limit=limit, offset=offset)
    if not result["success"]:
        return result
    data = result["data"]
    end = offset + limit
    if "total" in data and "filtered_total" in data:
        filtered_total = int(data["filtered_total"])
        data.update(
            jobs=[_summary(job) for job in data["jobs"]],
            total=int(data["total"]),
            filtered_total=filtered_total,
            offset=offset,
            limit=limit,
            has_more=end < filtered_total,
            next_offset=end if end < filtered_total else None,
        )
        return result
    # Fallback for mock adapters returning the unpaged list() shape.
    jobs = data["jobs"]
    matches = [job for job in reversed(jobs) if status is None or job["status"] == status]
    data.update(
        jobs=[_summary(job) for job in matches[offset:end]],
        total=len(jobs),
        filtered_total=len(matches),
        offset=offset,
        limit=limit,
        has_more=end < len(matches),
        next_offset=end if end < len(matches) else None,
    )
    return result


def add_job_diagnosis(result: dict[str, Any]) -> None:
    """Use only the durable error and the already authorized scanner.log tail."""
    job = (result.get("data") or {}).get("job")
    if not isinstance(job, dict) or job.get("status") not in _FALLBACK:
        return
    code = (job.get("error") or {}).get("code")
    diagnosis = {"code": code, "summary": _reason(job)}
    tool = "zscope.scan.events"
    step = "查看本次运行最后的事件，核对出错阶段和原始错误信息。"
    if code == "schedule_input_changed":
        tool = "zscope.schedules.list"
        step = "核对原预约状态，按当前工程输入重新确认扫描计划。"
    elif code in {"stop_window_reached", "stop_window_closed"}:
        tool = "zscope.schedules.list"
        step = "核对是否有下一次预约窗口。若是单次作业，请先确认新的截止时间再决定是否续跑。"
    elif job["status"] == "lost" or code == "owner_crashed":
        step = "查看最后一次上报的事件，检查主机或后台进程是否中断。"
    elif code in {"scanner_spawn_failed", "owner_spawn_failed", "working_directory_missing"}:
        step = "核对启动事件，检查工作目录是否存在、程序是否可执行以及作业目录是否可写。"
    elif code in {"scan_failed", "scan_incomplete", None}:
        tail = (result.get("log_tail") or "").lower()
        if "no space left on device" in tail:
            diagnosis["log_hint"] = "日志中出现磁盘空间不足的提示。"
            step = "核对出错阶段，检查工程和临时目录所在磁盘的可用空间。"
        elif any(
            text in tail for text in ("out of memory", "memoryerror", "cannot allocate memory")
        ):
            diagnosis["log_hint"] = "日志中出现内存分配失败的提示。"
            step = "核对出错阶段，检查可用内存和并发设置。"
        elif (
            ("fatal error:" in tail and ("not found" in tail or "no such file" in tail))
            or "undefined reference to" in tail
            or "duplicate symbol" in tail
        ):
            diagnosis["log_hint"] = "日志中出现编译或链接错误的线索。"
            tool = "zscope.build.diagnostics"
            step = "查看构建诊断，核对出错文件、编译参数和链接目标。"
        elif (job.get("report") or {}).get("available"):
            tool = "zscope.scan.result"
            step = "查看本次运行的报告，核对未完成的工作和覆盖范围。"
    result["diagnosis"] = {**diagnosis, "next_tool": tool, "next_step": step}
