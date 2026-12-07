"""Read-only access to the current session's document snapshot."""

from typing import Any

from ..wiki.ingestion.registry import DOC_KINDS
from .contracts import (
    ContractTool,
    OUTPUT_SCHEMA,
    ToolContract,
    invalid_request,
    object_schema,
    page_result,
    tool_result,
)

READ_ONLY = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}
SEARCH = ToolContract(
    "search_project_knowledge",
    "Search pinned project documentation and documented constraints. Verify assumptions against current code.",
    object_schema(
        {
            "query": {"type": "string", "minLength": 1, "maxLength": 300},
            "doc_kind": {"type": "string", "enum": list(DOC_KINDS)},
            "module_hint": {"type": "string", "maxLength": 300},
            "include_constraints": {"type": "boolean", "default": True},
            "offset": {"type": "integer", "minimum": 0, "default": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 15, "default": 6},
        },
        required=["query"],
    ),
    OUTPUT_SCHEMA,
    READ_ONLY,
)
READ = ToolContract(
    "read_knowledge_section",
    "Read a bounded page from a pinned documentation reference. Documentation supplies background only.",
    object_schema(
        {
            "ref_id": {"type": "string", "pattern": "^docref_[a-f0-9]{32}$", "maxLength": 39},
            "char_offset": {"type": "integer", "minimum": 0, "default": 0},
            "max_chars": {"type": "integer", "minimum": 1, "maximum": 4000, "default": 2400},
        },
        required=["ref_id"],
    ),
    OUTPUT_SCHEMA,
    READ_ONLY,
)


class KnowledgeTool(ContractTool):
    def __init__(self, service, contract):
        super().__init__(contract)
        self.service = service

    def execute(self, arguments: dict[str, Any]) -> dict[str, Any]:
        error = self.validate_arguments(arguments)
        if error:
            return error
        service = self.service
        if service is None or service.mode != "active":
            return tool_result(status="unavailable", missing=["当前会话未启用项目知识库"])
        if self.contract is SEARCH:
            query = arguments["query"].strip()
            if not query:
                return invalid_request(code="empty_query", path="query", message="请输入检索词")
            items = service.search_sections(
                query,
                doc_kind=arguments.get("doc_kind"),
                module_hint=arguments.get("module_hint"),
                include_constraints=arguments.get("include_constraints", True),
            )
            offset, limit = arguments.get("offset", 0), arguments.get("limit", 6)
            selected = items[offset : offset + limit]
            return tool_result(
                status="ok" if selected else "not_found",
                data={"items": selected},
                providers=["project_wiki"],
                page=page_result(offset, limit, len(selected), len(items)),
            )
        item = service.source_index.knowledge_section(arguments["ref_id"])
        if item is None:
            return tool_result(status="not_found", providers=["project_wiki"])
        offset, limit = arguments.get("char_offset", 0), arguments.get("max_chars", 2400)
        full = item["text"]
        body = full[offset : offset + limit]
        page = page_result(offset, limit, len(body), len(full))
        return tool_result(
            data={
                **item,
                "text": body,
                "next_char_offset": page["next_offset"],
                "has_more": page["has_more"],
            },
            providers=["project_wiki"],
            page=page,
        )


def knowledge_tools(service) -> list[KnowledgeTool]:
    return [KnowledgeTool(service, contract) for contract in (SEARCH, READ)]
