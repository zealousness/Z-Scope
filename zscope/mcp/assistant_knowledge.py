"""Assistant bindings for the project picker's Wiki and Review Memory services."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..web.projects import ProjectLibrary


def knowledge_tool(library: ProjectLibrary, name: str, args: dict[str, Any]) -> dict[str, Any]:
    section, action = name.split(".")
    project_id = args.pop("project_id")
    if action == "enable":
        return library.enable_knowledge(project_id, section)
    ctx = library.context(project_id)
    service = ctx.wiki if section == "wiki" else ctx.review_memory
    route = [action]
    method = "GET"
    if section == "wiki":
        wiki = ctx.wiki
        if action == "import_files":
            return wiki.import_paths(**args)
        if action == "import_markdown":
            return wiki.import_markdown(**args)
        if action in {"update_import", "remove_import"}:
            method = "PATCH" if action == "update_import" else "DELETE"
            route = ["imports", args.pop("import_id")]
        elif action == "set_brief_overrides":
            method, route = "PUT", ["brief"]
        elif action == "rebuild_status":
            route = ["rebuild"]
        elif action in {"rebuild", "search"}:
            method = "POST"
    elif action == "clarify":
        method, route = "POST", ["records", args.pop("review_id"), "clarify"]
    elif action == "promote":
        method, route = "POST", ["patterns", args.pop("pattern_id"), "promote"]
    elif action == "overturn":
        method = "POST"

    result: dict[str, Any] = service.handle(method, route, args)
    return result
