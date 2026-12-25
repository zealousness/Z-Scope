from pathlib import Path

from zscope.core.candidates.function_facts import (
    function_source_fragment,
    numbered_source_fragment,
)


def test_function_source_fragment_uses_exact_native_cpp_location(tmp_path: Path) -> None:
    source = tmp_path / "unit.cc"
    text = """namespace demo {
class Item {
 public:
  Item(int value);
};

Item::Item(int value) : value_(value) {
  if (value > 0) {
    value_++;
  }
}
}  // namespace demo
"""
    source.write_text(text, encoding="utf-8")
    offset = text.index("Item::Item")
    body = {
        "owner": {"file": str(source), "line": 7, "usr": "c:@N@demo@S@Item@F@Item#I#"},
        "callable": {"location": {"offset": offset}},
    }

    code, start, end = function_source_fragment(body, source_cache={})

    assert start == 7
    assert end == 11
    assert code.startswith("Item::Item(int value)")
    assert "value_++;" in code
    assert code.rstrip().endswith("}")


def test_function_source_fragment_missing_receipt_stays_unavailable() -> None:
    code, start, end = function_source_fragment({"owner": {}}, source_cache={})
    assert (code, start, end) == ("", 0, 0)


def test_numbered_source_fragment_preserves_absolute_native_lines() -> None:
    numbered = numbered_source_fragment("void demo() {\n  sink();\n}", start_line=41)

    assert numbered.splitlines() == [
        "41 | void demo() {",
        "42 |   sink();",
        "43 | }",
    ]


def test_legacy_fragment_skips_braced_initializers_and_defaults(tmp_path):
    source = tmp_path / "unit.cpp"
    for declaration in ("Foo::Foo() : x{1}, y{2}", "void f(Opts opts = {})"):
        definition = declaration + " { int *p = new int; delete p; delete p; }"
        source.write_text(definition + "\nvoid other() {}", encoding="utf-8")
        body = {"owner": {"file": str(source), "line": 1}}
        assert function_source_fragment(body, source_cache={}) == (definition, 1, 1)


def test_candidate_keeps_the_selected_build_with_conditional_source():
    from zscope.semantics.build_scope import bind_candidate_build_scope

    for selected, expected in (("dbg", "dbg"), ("other", None)):
        issue = {}
        bind_candidate_build_scope(
            [issue],
            {
                "build_context_id": selected,
                "program_facts": {"build_context_id": "dbg", "complete": True},
                "code": "void f(void) {\n#ifdef DEBUG\nlog_debug();\n#endif\n}",
            },
        )
        assert issue.get("build_context_id") == expected


def test_function_source_fragment_does_not_steal_next_macro_or_function_body(tmp_path: Path) -> None:
    source = tmp_path / "xfade.c"
    text = (
        "DIAGTL_TRANSITION(8, uint8_t, 1)\n"
        "DIAGTL_TRANSITION(16, uint16_t, 2)\n"
        "\n"
        "#define DIAGTR_TRANSITION(name, type, div) \\\n"
        "static void diagtr##name##_transition(int n) { \\\n"
        "    for (int i = 0; i < n; i++) out->data[i] = 0; \\\n"
        "}\n"
        "\n"
        "DEFINE_MULTI(\n"
        "    foo,\n"
        "    bar)\n"
        "static void real_next_fn(int x) {\n"
        "    return;\n"
        "}\n"
    )
    source.write_text(text, encoding="utf-8")
    off1 = text.index("DIAGTL_TRANSITION(8")
    body1 = {
        "owner": {"file": str(source), "line": 1, "name": "diagtl8_transition"},
        "definition_start": {"file": str(source), "line": 1, "offset": off1},
        "definition_end": {"file": str(source), "line": 1, "offset": off1},
    }
    code1, s1, e1 = function_source_fragment(body1, source_cache={})
    assert (code1, s1, e1) == ("DIAGTL_TRANSITION(8, uint8_t, 1)", 1, 1)
    assert "DIAGTR_TRANSITION" not in code1

    off_multi = text.index("DEFINE_MULTI(")
    body_multi = {
        "owner": {"file": str(source), "line": 9, "name": "multi_fn"},
        "definition_start": {"file": str(source), "line": 9, "offset": off_multi},
        "definition_end": {"file": str(source), "line": 9, "offset": off_multi},
    }
    code_m, sm, em = function_source_fragment(body_multi, source_cache={})
    assert (sm, em) == (9, 11)
    assert "DEFINE_MULTI(" in code_m and "bar)" in code_m
    assert "real_next_fn" not in code_m

    # Normal function whose definition_end is '}' still extracts full body.
    off_real = text.index("static void real_next_fn")
    end_real = text.rindex("}")
    body_real = {
        "owner": {"file": str(source), "line": 12, "name": "real_next_fn"},
        "definition_start": {"file": str(source), "line": 12, "offset": off_real},
        "definition_end": {"file": str(source), "line": 14, "offset": end_real},
    }
    code_r, sr, er = function_source_fragment(body_real, source_cache={})
    assert (sr, er) == (12, 14)
    assert "return;" in code_r
