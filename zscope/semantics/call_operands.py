"""Resolve call operands through the published contracts, never API spelling.

This source adapter is a discovery aid. Compiler checks independently bind the
operand to a real call before granting proof authority.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

from .contracts import ContractRegistry, code_tokens


@dataclass(frozen=True)
class CallOperand:
    name: str
    arguments: tuple[str, ...]
    expression: str
    argument_index: int
    contract_version: str
    trusted: bool


_C99_PRI_FORMAT_MACRO_RE = re.compile(
    r"^PRI[diouxX](?:8|16|32|64|PTR|MAX|LEAST(?:8|16|32|64)|FAST(?:8|16|32|64))$"
)
_QUOTED_STRING_LITERAL_RE = re.compile(r'^(?:u8|u|U|L)?"(?:\\.|[^"\\])*"$', re.S)


def _is_literal_string_tokens(tokens: list[str]) -> bool:
    from .contract_compiler import unparen

    tokens = unparen(tokens)
    if not tokens:
        return False
    # Support simple literal ternary selection `cond ? "fmt1" : "fmt2"`.
    depth_p = 0
    depth_b = 0
    q_idx = -1
    colon_idx = -1
    ternary_depth = 0
    for i, tok in enumerate(tokens):
        if tok == "(":
            depth_p += 1
        elif tok == ")":
            depth_p = max(0, depth_p - 1)
        elif tok == "[":
            depth_b += 1
        elif tok == "]":
            depth_b = max(0, depth_b - 1)
        elif depth_p == 0 and depth_b == 0:
            if tok == "?":
                if q_idx < 0:
                    q_idx = i
                ternary_depth += 1
            elif tok == ":" and ternary_depth > 0:
                ternary_depth -= 1
                if ternary_depth == 0 and colon_idx < 0:
                    colon_idx = i
                    break
    if q_idx > 0 and colon_idx > q_idx + 1 and colon_idx + 1 < len(tokens):
        return _is_literal_string_tokens(tokens[q_idx + 1 : colon_idx]) and _is_literal_string_tokens(
            tokens[colon_idx + 1 :]
        )

    filtered = [
        token
        for i, token in enumerate(tokens)
        if not (
            token in {"u8", "u", "U", "L"} and i + 1 < len(tokens) and tokens[i + 1].startswith('"')
        )
    ]
    if not filtered:
        return False
    has_string = False
    for token in filtered:
        if _QUOTED_STRING_LITERAL_RE.fullmatch(token):
            has_string = True
        elif _C99_PRI_FORMAT_MACRO_RE.fullmatch(token):
            continue
        else:
            return False
    return has_string


def is_literal_string(expression: str) -> bool:
    return _is_literal_string_tokens(code_tokens(expression))


def call_operands(
    registry: ContractRegistry, text: str, role: str, *, file_path: str = ""
) -> list[CallOperand]:
    from .contract_compiler import closing, split_tokens

    tokens = code_tokens(text)
    result = []
    for index, name in enumerate(tokens[:-1]):
        if tokens[index + 1] != "(" or not re.fullmatch(r"[A-Za-z_]\w*", name):
            continue
        end = closing(tokens, index + 1)
        if end >= len(tokens) or tokens[end] != ")":
            continue
        # A declaration/definition is not an invocation of its own contract.
        if end + 1 < len(tokens) and tokens[end + 1] == "{":
            continue
        args = ["".join(part) for part in split_tokens(tokens[index + 2 : end])]
        contracts = registry.find(name, role, file_path)
        bindings = {
            (c.carrier.argument_index, c.carrier.resolve(args))
            for c in contracts
            if c.carrier.kind == "argument" and c.carrier.argument_index is not None
        }
        # Conflicting overloads/mappings must be resolved by the compiler.
        if len(bindings) != 1:
            continue
        slot, expression = next(iter(bindings))
        if not expression or slot is None or slot >= len(args):
            continue
        result.append(
            CallOperand(
                name,
                tuple(args),
                expression,
                slot,
                registry.version,
                bool(contracts) and all(c.effects_trusted for c in contracts),
            )
        )
    return result
