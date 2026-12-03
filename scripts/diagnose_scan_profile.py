"""Read a scan report or archived three-depth summaries without starting a scan."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import sys
from typing import Any, Iterable

from zscope.benchmarking.protocol import finding_attribution, report_issues, score_report
from zscope.common.scan_profile import TOP
from zscope.reporting.json_io import read_report


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def usage_rows(path: Path) -> Iterable[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        for line, raw in enumerate(handle, 1):
            if raw.strip():
                row = json.loads(raw)
                if not isinstance(row, dict):
                    raise ValueError(f"{path}:{line} expected one usage event")
                yield row


def ratio(value: float, total: float | None) -> float | None:
    return value / total if total else None


def phase_report(phases: dict, wall: float | None) -> dict:
    return {
        k: {"seconds": v, "share": ratio(v, wall)}
        for k, v in phases.items()
        if k in TOP or k == "unaccounted_gap_s"
    }


def percentile(ordered: list[int], q: float) -> int:
    return ordered[max(0, math.ceil(len(ordered) * q) - 1)]


def usage_profile(rows: Iterable[dict], functions: dict[str, str]) -> dict:
    groups: dict[tuple[str, str], list[int]] = defaultdict(list)
    lengths: Counter = Counter()
    time_at_length: Counter = Counter()
    errors: Counter = Counter()
    statuses: Counter = Counter()
    cost: dict[str, Counter] = defaultdict(Counter)
    for row in rows:
        attribution = row.get("attribution") or {}
        group = tuple(
            str(row.get(k) or attribution.get(k) or "unknown") for k in ("agent", "call_kind")
        )
        key = (group[0], group[1])
        ms = int(row.get("duration_ms") or 0)
        groups[key].append(ms)
        if row.get("finish_reason") == "length":
            lengths[key] += 1
            time_at_length[key] += ms
        if (status := row.get("http_status")) is not None and int(status) >= 400:
            statuses[str(status)] += 1
        category = row.get("error_category")
        if category or row.get("outcome") == "failed_unknown_usage":
            errors[category or "unclassified_failure"] += 1
        uid = row.get("validation_cluster_uid") or attribution.get("validation_cluster_uid")
        if uid:
            cost[uid].update(
                duration_ms=ms, total_tokens=int(row.get("total_tokens") or 0), calls=1
            )
    by_call = []
    for key, durations in sorted(groups.items()):
        durations.sort()
        by_call.append(
            {
                "agent": key[0],
                "call_kind": key[1],
                "calls": len(durations),
                "p50_ms": percentile(durations, 0.50),
                "p95_ms": percentile(durations, 0.95),
                "max_ms": durations[-1],
                "length_count": lengths[key],
                "length_ratio": lengths[key] / len(durations),
                "length_duration_ms": time_at_length[key],
            }
        )

    def ranked(metric: str) -> list[dict]:
        return [
            {"validation_cluster_uid": uid, "function": functions.get(uid), **cost[uid]}
            for uid in sorted(cost, key=lambda uid: (-cost[uid][metric], uid))[:10]
        ]

    return {
        "by_agent_call_kind": by_call,
        "duration_ms": sum(map(sum, groups.values())),
        "length_count": sum(lengths.values()),
        "calls": sum(map(len, groups.values())),
        "http_status_counts": dict(statuses),
        "http_error_breakdown": dict(errors),
        "slowest_clusters": ranked("duration_ms"),
        "highest_token_clusters": ranked("total_tokens"),
    }


def candidate_profile(report: dict) -> tuple[dict, dict]:
    meta = report.get("metadata") or {}
    terminal = (
        report.get("candidate_terminal_states") or meta.get("candidate_terminal_states") or []
    )
    details = [*report_issues(report), *(meta.get("audit_observations") or [])]
    by_uid = {r["validation_cluster_uid"]: r for r in details if r.get("validation_cluster_uid")}
    rows = (
        [
            {**by_uid.get(r.get("validation_cluster_uid"), {}), **(r.get("issue") or {}), **r}
            for r in terminal
        ]
        if terminal
        else details
    )
    groups: dict[tuple[str, str], Counter] = defaultdict(Counter)
    reasons: Counter = Counter()
    stops: Counter = Counter()
    functions = {}
    for row in rows:
        attribution = row.get("attribution") or row.get("finding_attribution") or {}
        uid = row.get("validation_cluster_uid")
        if uid:
            functions[uid] = row.get("function") or row.get("function_name")
        level = (
            row.get("decision_level")
            or attribution.get("decision_level")
            or finding_attribution(row)["decision_level"]
        )
        rule = (
            row.get("rule_id")
            or row.get("rule")
            or (row.get("evidence_pack") or {}).get("rule_id")
            or "unknown"
        )
        disposition = (
            row.get("candidate_disposition")
            or row.get("terminal_disposition")
            or row.get("terminal_state")
            or row.get("status")
            or "unknown"
        )
        bucket = groups[str(level), str(rule)]
        bucket[disposition] += 1
        if disposition == "needs_review":
            sub = (
                row.get("needs_review_sub_state")
                or row.get("needs_review_reason")
                or row.get("review_disposition_reason")
                or row.get("promotion_reason")
                or "unspecified"
            )
            bucket[f"needs_review/{sub}"] += 1
        stop = row.get("validator_v3_stop_reason")
        if not stop:
            stop = next(
                (
                    item.get("stop_reason")
                    for item in reversed(row.get("validator_pass_history") or [])
                    if isinstance(item, dict) and item.get("pass") == "investigation_synthesis"
                ),
                None,
            )
        if stop:
            stops[stop] += 1
        failures = {
            str(failure).split(":", 1)[0]
            for key in (
                "evidence_gate",
                "validator_claim_replay",
                "validator_counter_claim_replay",
                "validator_semantic_counter_claim_replay",
            )
            for failure in (row.get(key) or {}).get("failures") or []
        }
        reasons.update(failures)
    return (
        {
            "by_decision_level_rule": [
                {"decision_level": k[0], "rule_id": k[1], "dispositions": v}
                for k, v in sorted(groups.items())
            ],
            "claim_rejection_reasons": dict(reasons.most_common(10)),
            "v3_stop_reasons": stops,
        },
        functions,
    )


def scores(scored: dict) -> dict:
    return {
        key: scored.get(source)
        for key, source in (
            ("TP", "true_positives"),
            ("raw_FP", "false_positives_raw"),
            ("effective_FP", "false_positives_effective"),
            ("truth_covered_additional", "truth_covered_additional_count"),
            ("same_product_root", "same_product_root_count"),
            ("recall_by_cwe", "per_cwe_recall"),
        )
    }


def diagnose(report: dict, usage: Iterable[dict] | None, metrics: dict, truth: dict | None) -> dict:
    meta = {**(report.get("metadata") or {}), **metrics, **(metrics.get("metadata") or {})}
    summary = report.get("summary") or {}
    wall = meta.get("scan_wall_seconds", summary.get("batch_wall_seconds"))
    phases = meta.get("phase_timings_seconds") or {}
    outcomes, functions = candidate_profile(report)
    embedded = (meta.get("llm_usage") or summary.get("llm_usage") or {}).get(
        "scan_token_usage"
    ) or {}
    llm = usage_profile(usage, functions) if usage is not None else None
    if llm is None and (attribution := embedded.get("usage_attribution")):
        truncated = attribution.get("by_finish_reason", {}).get("length", {})
        total = attribution["totals"]
        llm = {
            "calls": total["request_count"],
            "duration_ms": total["duration_ms"],
            "length_count": truncated.get("request_count", 0),
            "length_duration_ms": truncated.get("duration_ms", 0),
            "by_agent_call_kind": None,
            "http_error_breakdown": embedded.get("http_error_breakdown"),
            "http_status_counts": embedded.get("http_status_counts"),
        }
    profile = meta.get("concurrency_profile") or {}
    configured = meta.get("effective_concurrency") or {}
    waits = meta.get("llm_wait_and_errors") or embedded
    parallelism = profile.get("effective_llm_parallelism")
    if llm is not None and (usage is not None or parallelism is None):
        parallelism = ratio(llm["duration_ms"] / 1000, wall)
    gaps = {}
    for limit, observed in (
        ("llm_max_inflight", "avg_inflight_http_requests"),
        ("validator_workers", "avg_active_validator_workers"),
    ):
        if limit in configured and observed in profile:
            gaps[limit] = {
                "capacity": configured[limit],
                "observed_avg": profile[observed],
                "unused_avg_capacity": configured[limit] - profile[observed],
            }
    return {
        "scan_wall_seconds": wall,
        "phases": phase_report(phases, wall),
        "phase_details_seconds": {
            k: v for k, v in phases.items() if k not in TOP and k != "unaccounted_gap_s"
        },
        "effective_llm_parallelism": parallelism,
        "configured": configured,
        "concurrency_profile": profile,
        "capacity_comparison": gaps,
        "waits": {
            k: {"ms": waits[k], "worker_seconds_per_wall_second": ratio(waits[k] / 1000, wall)}
            for k in ("total_backoff_sleep_ms", "total_cooldown_wait_ms", "total_semaphore_wait_ms")
            if k in waits
        },
        "llm": llm,
        "http_status_counts": waits.get(
            "http_status_counts", llm["http_status_counts"] if llm else None
        ),
        "http_error_breakdown": waits.get(
            "http_error_breakdown", llm["http_error_breakdown"] if llm else None
        ),
        "subprocesses": {
            k: {**v, "hit_rate": ratio(v["cache_hits"], v["calls"] + v["cache_hits"])}
            for k, v in (meta.get("subprocess_profile") or {}).items()
        },
        "validation": outcomes,
        "accuracy": scores(score_report(report, truth)) if truth is not None else None,
    }


def archived(metrics: dict, breakdown: dict) -> dict:
    profiles = {}
    for mode, scored in metrics.items():
        group = breakdown[mode]["groups"]
        total_ms = sum(row["duration_ms"] for row in group["agent"].values())
        truncated = group["finish_reason"].get("length", {})
        calls = breakdown[mode]["events"]
        wall = scored["scan_wall_seconds"]
        profiles[mode] = {
            "scan_wall_seconds": wall,
            "effective_llm_parallelism": ratio(total_ms / 1000, wall),
            "llm": {
                "duration_ms": total_ms,
                "calls": calls,
                "length_count": truncated.get("calls", 0),
                "length_ratio": ratio(truncated.get("calls", 0), calls),
                "length_duration_ms": truncated.get("duration_ms", 0),
                "by_agent_call_kind": None,
            },
            "accuracy": scores(scored),
            "source_resolution": "archived_marginal_totals",
        }
    return profiles


def markdown(profiles: dict) -> str:
    lines = [
        "| 扫描 | 墙钟秒 | 有效 LLM 并行度 | 调用 | 截断 | 未归因秒 |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for name, row in profiles.items():
        llm = row.get("llm") or {}

        def number(value: Any) -> str:
            return "—" if value is None else f"{value:.2f}"

        gap = (row.get("phases", {}).get("unaccounted_gap_s") or {}).get("seconds")
        lines.append(
            f"| {name} | {number(row['scan_wall_seconds'])} | {number(row['effective_llm_parallelism'])} | "
            f"{llm.get('calls', '—')} | {llm.get('length_count', '—')} | {number(gap)} |"
        )
    for name, row in profiles.items():
        waits = row.get("waits") or {}
        if waits:
            lines.append(
                "\n"
                + name
                + " 等待（累计工作线程秒）｜"
                + " · ".join(f"{k}: {v['ms']/1000:.3f}" for k, v in waits.items())
            )
        tools = sorted(
            ((v["total_s"], k) for k, v in (row.get("subprocesses") or {}).items() if v["calls"]),
            reverse=True,
        )
        if tools:
            lines.append(f"\n{name} 外部工具｜" + " · ".join(f"{k} {v:.3f}s" for v, k in tools[:3]))
        accuracy = row.get("accuracy") or {}
        if accuracy.get("TP") is not None:
            lines.append(
                f"\n{name} 评分｜TP {accuracy['TP']} · raw FP {accuracy['raw_FP']} · 同真值额外报告 {accuracy['truth_covered_additional']} · effective FP {accuracy['effective_FP']}"
            )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--report", type=Path, required=True, help="report.json or a three-depth archive directory"
    )
    parser.add_argument("--usage", type=Path)
    parser.add_argument("--metrics", type=Path)
    parser.add_argument("--truth", type=Path)
    parser.add_argument("--format", choices=("both", "json", "markdown"), default="both")
    args = parser.parse_args()
    if args.report.is_dir():
        if any((args.usage, args.metrics, args.truth)):
            parser.error(
                "archive directory mode reads its own metrics.json and usage-breakdown.json"
            )
        result = archived(
            read_json(args.report / "metrics.json"), read_json(args.report / "usage-breakdown.json")
        )
    else:
        report = read_report(args.report)
        sidecar = args.report.with_suffix(".timings.json")
        metrics = args.metrics or (sidecar if sidecar.exists() else None)
        result = {
            "scan": diagnose(
                report,
                usage_rows(args.usage) if args.usage else None,
                read_json(metrics) if metrics else {},
                read_json(args.truth) if args.truth else None,
            )
        }
    if args.format in {"json", "both"}:
        print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
    if args.format in {"markdown", "both"}:
        print(markdown(result), file=sys.stderr if args.format == "both" else sys.stdout)


if __name__ == "__main__":
    main()
