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
