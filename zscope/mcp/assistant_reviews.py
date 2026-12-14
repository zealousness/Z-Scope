"""Project-bound, one-use review requests. Tool arguments cannot supply user choices."""

from __future__ import annotations

from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass
import json
from pathlib import Path
import secrets
import threading
import time
from typing import Any, Callable, TYPE_CHECKING
from urllib.parse import urlencode

if TYPE_CHECKING:
    from ..web.semantics_service import SemanticsService

Row = dict[str, Any]
FORM: ContextVar[tuple[str, Callable[[Row], Row]] | None] = ContextVar("review_form", default=None)
_TTL = 30 * 60
_ACTIONS = {"confirmed": "确认", "rejected": "拒绝", "pending": "退回待审"}


def _text(value: Any) -> str:
    if isinstance(value, str):
        return " ".join(value.splitlines())
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return "、".join(_text(v) for v in value)
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _protocol_spec_lines(row: Row) -> list[str]:
    from ..config.catalog_reviews import (
        HANDLE_CLOSE_ON_ERROR,
        HANDLE_VALIDITY_KINDS,
        OWNERSHIP_KINDS,
        RECLAMATION_SCOPES,
        RELEASE_SEMANTICS,
        SUCCESS_CONDITIONS,
    )

    lines: list[str] = []
    spec = row.get("protocol_spec")
    if isinstance(spec, dict):
        own = spec.get("ownership_domain") or {}
        own_kind = own.get("kind", "unknown")
        own_text = OWNERSHIP_KINDS.get(own_kind, own_kind)
        if own_kind == "parameter":
            own_text += f"（获取 arg[{own.get('acquire_param_index')}] / 释放 arg[{own.get('release_param_index')}]"
            own_text += "，要求同一实例）" if own.get("same_instance_required") else "）"
        elif own_kind == "global" and own.get("global_name"):
            own_text += f"（{own['global_name']}）"
        lines.append("资源归属 " + own_text)

        sc = spec.get("success_condition") or {}
        sc_text = SUCCESS_CONDITIONS.get(sc.get("kind", ""), str(sc.get("kind", "")))
        if sc.get("kind") == "return_not_equal" and sc.get("invalid_value") is not None:
            sc_text += f"（无效值 {sc['invalid_value']}）"
        lines.append("结构化成立条件 " + sc_text)

        if row.get("protocol") == "handle":
            hv = spec.get("handle_validity") or {}
            hv_text = HANDLE_VALIDITY_KINDS.get(hv.get("kind", ""), str(hv.get("kind", "")))
            if hv.get("invalid_value") is not None:
                hv_text += f"（无效值 {hv['invalid_value']}）"
            close_text = HANDLE_CLOSE_ON_ERROR.get(
                hv.get("close_on_error", ""), str(hv.get("close_on_error", ""))
            )
            lines.append(f"句柄有效性 {hv_text}；{close_text}")

        rs = spec.get("reclamation_scope") or {}
        rs_text = RECLAMATION_SCOPES.get(rs.get("kind", ""), str(rs.get("kind", "")))
        rel_text = RELEASE_SEMANTICS.get(
            spec.get("release_semantics", ""), str(spec.get("release_semantics", ""))
        )
        lines.append(f"回收范围 {rs_text}；释放语义 {rel_text}")

    support = row.get("support")
    if isinstance(support, dict):
        label = support.get("label") or support.get("level") or ""
        roles = support.get("executable_roles") or {}
        role_vals = [str(v) for v in roles.values() if v]
        role_note = f"（{' / '.join(role_vals)}）" if role_vals else ""
        lines.append(f"协议支持度 {label}{role_note}")
        missing = support.get("missing_capabilities") or []
        if missing:
            parts = [
                f"[{'阻塞' if m.get('blocking') else '受限'}] {m.get('label', m.get('code'))}"
                for m in missing
            ]
            lines.append("缺失或受限能力 " + "；".join(parts))
    return lines


def _options(preview: Row) -> list[Row]:
    from ..config.catalog_reviews import DECISIONS, PROMOTE_ACTIONS, PROTOCOLS

    options = []
    conditions = {c["id"]: c for c in preview.get("review_conditions", [])}
    for index, row in enumerate(preview.get("changes") or preview.get("review_items", []), 1):
        decision = row["decision"]
        if "relation_id" in row and "action" in row:
            from ..config.api_directory import CATEGORIES

            action = row["action"]
            title = f'{PROMOTE_ACTIONS[action]} · {_text(row["title"])}'
            lines = [
                CATEGORIES.get(row["category"], row["category"]) + " · " + _text(row["family"]),
                _text(row["basis"]),
                f'独立调用者 {row["caller_count"]} 个',
                "成立条件 " + _text(row["condition"] or "未说明"),
                *_protocol_spec_lines(row),
            ]
            compiled = row.get("compiled_interfaces") or []
            if compiled:
                lines.append(
                    "正式契约条目 "
                    + "、".join(f"{c['name']}({c['role']}/{c['basis']})" for c in compiled)
                )
            elif action == "demote" and row.get("interface_ids"):
                lines.append("将移除正式契约 " + "、".join(row["interface_ids"]))
            before = row.get("previous") or {}
            if before.get("promoted") and action == "promote":
                lines.append("更新已有正式契约（同步最新接口目录说明）")
            if row.get("missing_evidence"):
                lines.append("缺失证据 " + _text(row["missing_evidence"]))
            note = row["note"]
        elif "key" in row and "action" in row:
            action = row["action"]
            separator = " → " if row["protocol"].startswith("bulk_") else " ↔ "
            title = f'{PROMOTE_ACTIONS[action]} · {row["acquire"]}{separator}{row["release"]}'
            family = row["resource_family"].rsplit("@", 1)[-1]
            lines = [
                PROTOCOLS[row["protocol"]] + " · " + family,
                f'独立调用者 {row["caller_count"]} 个，观察到配对的调用者 {row["paired_callers"]} 个',
                "成立条件 " + _text(row["condition"] or "未说明"),
                *_protocol_spec_lines(row),
            ]
            compiled = row.get("compiled_interfaces") or []
            if compiled:
                lines.append(
                    "正式契约条目 "
                    + "、".join(f"{c['name']}({c['role']}/{c['basis']})" for c in compiled)
                )
            elif action == "demote" and row.get("interface_ids"):
                lines.append("将移除正式契约 " + "、".join(row["interface_ids"]))
            before = row.get("previous") or {}
            if before.get("promoted") and action == "promote":
                lines.append("更新已有正式契约（同步最新目录协议规格）")
            if before.get("protocol") and before["protocol"] != row["protocol"]:
                lines.append("原协议 " + PROTOCOLS[before["protocol"]])
            if row["missing_evidence"]:
                lines.append("缺失证据 " + _text(row["missing_evidence"]))
            if row["has_counterexamples"]:
                lines.append("部分调用样例的资源归属不同，未计入配对。")
            note = row["note"]
        elif "relation_id" in row:
            from ..config.api_directory import CATEGORIES

            title = f'{DECISIONS[decision]} · {_text(row["title"])}'
            lines = [
                "仅目录 · " + CATEGORIES[row["category"]] + " · " + _text(row["family"]),
                _text(row["basis"]), f'独立调用者 {row["caller_count"]} 个',
                "成立条件 " + _text(row["condition"] or "未说明"),
                *_protocol_spec_lines(row),
            ]
            if row["custom_label"]:
                lines.append("项目类别 " + _text(row["custom_label"]))
            if row.get("needs_recheck"):
                lines.append("同名关系的定义或构建已变化，本次需重新核对。")
            if row["missing_evidence"]:
                lines.append("缺失证据 " + _text(row["missing_evidence"]))
            note = row["note"]
        elif "key" in row:
            separator = " → " if row["protocol"].startswith("bulk_") else " ↔ "
            title = f'{DECISIONS[decision]} · {row["acquire"]}{separator}{row["release"]}'
            family = row["resource_family"].rsplit("@", 1)[-1]
            lines = [
                PROTOCOLS[row["protocol"]] + " · " + family,
                f'独立调用者 {row["caller_count"]} 个，观察到配对的调用者 {row["paired_callers"]} 个',
                "成立条件 " + _text(row["condition"] or "未说明"),
                *_protocol_spec_lines(row),
            ]
            before = row["previous"]
            if before["decision"] != "unreviewed":
                lines.append("原决定 " + DECISIONS[before["decision"]])
            if before["protocol"] != row["protocol"]:
                lines.append("原协议 " + PROTOCOLS[before["protocol"]])
            if before["condition"] != row["condition"]:
                lines.append("原条件 " + _text(before["condition"]))
            if before["note"] and before["note"] != row["note"]:
                lines.append("原备注 " + _text(before["note"]))
            if row["missing_evidence"]:
                lines.append("缺失证据 " + _text(row["missing_evidence"]))
            if row["has_counterexamples"]:
                lines.append("部分调用样例的资源归属不同，未计入配对。")
            note = row["note"]
        else:
            selector = row["selector"]
            title = f'{_ACTIONS[decision]} · {selector.get("name") or row["id"]}'
            lines = [row["collection"] + " / " + row["id"], "原状态 " + row["previous"]]
            if selector:
                lines.append("目标 " + _text(selector))
            if row["effects"]:
                lines.append("效果 " + _text(row["effects"]))
            if row["pairs"]:
                lines.append("配对 " + _text(row["pairs"]))
            change = conditions.get(row["id"]) if row["collection"] == "interfaces" else None
            if change:
                if change["auto_promoted"]:
                    title += "（将改为每次调用都生效）"
                    lines.append("注意，效果未知将改为每次调用都生效。")
                lines.extend(
                    ["原条件 " + _text(change["before"]), "提交后 " + _text(change["after"])]
                )
            note = row["reason"]
        labels: list[str] = []
        if row["builds"]:
            prefixes = [key[:12] for key in row["builds"]]
            labels = prefixes if len(set(prefixes)) == len(prefixes) else row["builds"]
            title += " · " + (f"{len(labels)} 个构建" if len(labels) > 1 else "构建 " + labels[0])
        if note:
            lines.append("备注 " + _text(note))
        options.append(
            {
                "id": f"item_{index}",
                "title": title,
                "description": "\n".join(lines),
                "builds": labels,
            }
        )
    return options


@dataclass
class _Review:
    path: Path
    session: str
    deadline: float
    endpoint: str
    payload: Row
    public: Row


class ReviewInbox:
    """Keep the original preflight on the server. Never hold a project lock while asking."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._reviews: dict[str, _Review] = {}

    def prepare(self, service: SemanticsService, project_id: str, endpoint: str, args: Row) -> Row:
        payload = deepcopy(args)
        payload.pop("preview", None)
        status, preview = service.post(endpoint, {**payload, "preview": True})
        if status >= 400:
            return {**preview, "success": False}
        if preview.get("unchanged"):
            skip = set(preview["unchanged"])
            payload["items"] = [item for item in payload["items"] if item["key"] not in skip]
        elif preview.get("review_items"):
            pairs = list(zip(preview["review_items"], payload["items"], strict=True))
            preview["unchanged"] = [r["id"] for r, _ in pairs if r["unchanged"]]
            rows = [r for r, _ in pairs if not r["unchanged"]]
            payload["items"] = [i for r, i in pairs if not r["unchanged"]]
            ids = {r["id"] for r in rows if r["collection"] == "interfaces"}
            preview.update(
                review_items=rows,
                count=len(rows),
                scope=[f"{r['collection']}:{r['id']}" for r in rows],
                review_conditions=[c for c in preview["review_conditions"] if c["id"] in ids],
            )
        if not payload["items"]:
            return {
                **preview,
                "success": True,
                "saved": False,
                "state": "unchanged",
                "next": "Already recorded. No new confirmation needed.",
            }
        form = FORM.get()
        token = secrets.token_urlsafe(24)
        catalog = endpoint.endswith("/recommendations")
        promote = endpoint.endswith("/recommendations/promote")
        if catalog:
            scope = "catalog_only"
            message = "仅登记目录关系，不改变扫描契约。"
        elif promote:
            scope = "executable_contract"
            message = "将把选中的推荐配对转为正式可执行契约（写入 zscope.semantics.yaml）或撤销已转正契约。"
        else:
            scope = "manual_review"
            message = "将修改正式审阅决定。"
        message += "只勾选你同意的条目。未勾选的条目保持不变。"
        public = {
            "review_id": token,
            "project_id": project_id,
            "project": str(service.config_path),
            "mode": "form" if form else "web",
            "state": "pending",
            "scope": scope,
            "message": message,
            "options": _options(preview),
            "expires_at": int(time.time()) + _TTL,
            "saved": False,
            "next": "Ask the user once via confirm_review (form) or the web link. Never decide for them.",
        }
        if not form:
            public["web_path"] = (
                "/?" + urlencode({"project": project_id}) + "#tab=semantics&review=" + token
            )
        with self._lock:
            now = time.monotonic()
            self._reviews = {k: v for k, v in self._reviews.items() if v.deadline > now}
            self._reviews[token] = _Review(
                service.config_path, form[0] if form else "", now + _TTL, endpoint, payload, public
            )
        return {**preview, "success": True, "saved": False, "confirmation": deepcopy(public)}

    def _lookup(self, path: Path, token: str, session: str) -> _Review:
        review = self._reviews.get(token)
        if (
            review is None
            or review.deadline <= time.monotonic()
            or review.path != path
            or review.session != session
        ):
            raise ValueError("确认请求已失效或不属于当前工程与客户端，请重新预检。")
        return review

    def status(self, path: Path, token: str, session: str = "") -> Row:
        with self._lock:
            return deepcopy(self._lookup(path, token, session).public)

    def request(self, service: SemanticsService, token: str) -> Row:
        """The MCP tool can open a client form or check a receipt, never check a box."""
        form = FORM.get()
        if not form:
            return self.status(service.config_path, token)
        session, ask = form
        with self._lock:
            review = self._lookup(service.config_path, token, session)
            if review.public["state"] != "pending":
                return deepcopy(review.public)
            review.public["state"] = "asking"
        properties = {
            option["id"]: {
                "title": option["title"],
                "description": option["description"]
                + (
                    "\n构建实例 " + ", ".join(option["builds"]) if len(option["builds"]) > 1 else ""
                ),
                "type": "boolean",
                "default": False,
            }
            for option in review.public["options"]
        }
        try:
            response = ask(
                {
                    "message": review.public["project"] + "\n" + review.public["message"],
                    "requestedSchema": {"type": "object", "properties": properties},
                }
            )
            values = response.get("content", {})
            if (
                response.get("action") != "accept"
                or not isinstance(values, dict)
                or any(k not in properties or type(v) is not bool for k, v in values.items())
            ):
                values = {}
            return self.decide(service, token, [k for k, v in values.items() if v], session=session)
        finally:
            with self._lock:
                if review.public["state"] == "asking":
                    review.public.update(state="cancelled", next="No decisions saved.")

    def decide(
        self, service: SemanticsService, token: str, selected: list[str], *, session: str = ""
    ) -> Row:
        """Reached only by a browser selection or the matching client form response."""
        with self._lock:
            review = self._lookup(service.config_path, token, session)
            info = review.public
            choices = {option["id"] for option in info["options"]}
            if (
                not isinstance(selected, list)
                or any(not isinstance(k, str) or k not in choices for k in selected)
                or len(set(selected)) != len(selected)
            ):
                raise ValueError("请选择本批次中明确列出的条目。")
            if info["state"] != ("asking" if session else "pending"):
                return deepcopy(info)
            if not selected:
                info.update(state="cancelled", next="No decisions saved.")
                return deepcopy(info)
            items = [
                item
                for option, item in zip(info["options"], review.payload["items"], strict=True)
                if option["id"] in selected
            ]
            info.update(state="saving", next="Check this receipt. Do not submit another batch.")
        try:
            status, data = service.post(
                review.endpoint, {**review.payload, "items": items}, review_source="mcp"
            )
        except Exception:
            with self._lock:
                info.update(state="failed", next="Check the current decisions before retrying.")
            raise
        with self._lock:
            if status < 400:
                info.update(
                    state="saved",
                    saved=True,
                    selected=selected,
                    count=len(items),
                    next="Saved. Do not ask again or resubmit.",
                )
                for key in ("version", "review_conditions", "changes"):
                    if key in data:
                        info[key] = data[key]
            else:
                info.update(
                    state="failed",
                    error=data["error"],
                    code=data.get("code"),
                    next="Check current evidence and decisions. Do not auto-retry.",
                )
            return deepcopy(info)
