"""Ordered entry-route publication for concurrently prepared translation units."""

from dataclasses import dataclass
from typing import Any

RouteRows = dict[str, list[dict[str, Any]]]
_RouteKey = tuple[str, tuple[str, ...]]


@dataclass
class _RouteUpdate:
    functions: set[str]
    additions: dict[str, dict[_RouteKey, dict[str, Any]]]
    unclosed_edges: list[dict[str, Any]]


class OrderedBuildRoutes:
    """Preview earlier builds' routes without publishing speculative results."""

    def __init__(
        self, project_routes: RouteRows, functions: set[str], unclosed_edges: list[dict[str, Any]]
    ) -> None:
        self.project_routes = project_routes
        self.functions = functions
        self.unclosed_edges = unclosed_edges
        self._published: dict[str, set[_RouteKey]] = {}
        self._preview: dict[str, dict[_RouteKey, dict[str, Any]]] = {}
        self._updates: dict[str, _RouteUpdate] = {}

    def stage(
        self,
        build: str,
        functions: set[str],
        discovered: RouteRows,
        unclosed_edges: list[dict[str, Any]],
    ) -> RouteRows:
        additions: dict[str, dict[_RouteKey, dict[str, Any]]] = {}
        for function, rows in discovered.items():
            committed = self._published.get(function, set())
            preview = self._preview.setdefault(function, {})
            for row in rows:
                key = (row["entry_identity"], tuple(row["call_path"]))
                if key not in committed and key not in preview:
                    preview[key] = row
                    additions.setdefault(function, {})[key] = row
            if not preview:
                del self._preview[function]
        self._updates[build] = _RouteUpdate(functions, additions, unclosed_edges)
        return {
            name: [*self.project_routes.get(name, ()), *self._preview.get(name, {}).values()]
            for name in functions
            if self.project_routes.get(name) or self._preview.get(name)
        }

    def commit(self, build: str) -> None:
        update = self._updates.pop(build)
        self.functions.update(update.functions)
        self.unclosed_edges.extend(update.unclosed_edges)
        for function, additions in update.additions.items():
            self.project_routes.setdefault(function, []).extend(additions.values())
            self._published.setdefault(function, set()).update(additions)
            preview = self._preview[function]
            for key in additions:
                del preview[key]
            if not preview:
                del self._preview[function]

    def reset(self) -> None:
        """Discard route previews for work which did not reach ordered merge."""
        self._updates.clear()
        self._preview.clear()
