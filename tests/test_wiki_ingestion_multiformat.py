import base64
import json
from types import SimpleNamespace

import pytest
import yaml
from click.testing import CliRunner
from docx import Document
from openpyxl import Workbook
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject, NumberObject

from zscope.cli.init import render_project_config
from zscope.cli.wiki import main
from zscope.config.v3 import parse_user_config_v3_document
from zscope.framework.conversation_recorder import (
    disable_conversation_recording,
    enable_conversation_recording,
)
from zscope.framework.llm_client import LLMClient
from zscope.wiki.ingestion import converters
from zscope.wiki.ingestion.registry import ImportRegistry
from zscope.wiki.source_index import SourceIndex
from zscope.wiki.source_manifest import build_source_manifest


def test_template_and_legacy_defaults(tmp_path):
    path = tmp_path / "zscope.yaml"
    data = yaml.safe_load(render_project_config(tmp_path, language="java"))
    config = parse_user_config_v3_document(path, data)
    assert config.project.options.wiki.mode == config.project.options.review_memory.mode == "active"
    assert (
        config.project.options.wiki.project_brief_enabled
        and config.project.options.wiki.auto_maintain
    )
    assert config.project.options.review_memory.auto_fold_verified_matches
    del data["project"]["wiki"], data["project"]["review_memory"]
    legacy = parse_user_config_v3_document(path, data).project.options
    assert legacy.wiki.mode == legacy.review_memory.mode == "off"
    for ref in ("default", "missing"):
        data["project"]["wiki"] = {"vision_llm_ref": ref}
        with pytest.raises(ValueError, match="supports_vision"):
            parse_user_config_v3_document(path, data)
    data["llms"]["vision"] = {**data["llms"]["default"], "supports_vision": True}
    data["project"]["wiki"]["vision_llm_ref"] = "vision"
    assert parse_user_config_v3_document(path, data).llms["vision"].supports_vision


def test_offline_formats(tmp_path):
    doc = Document()
    doc.add_heading("Overview", 1)
    doc.add_paragraph("Never discard the ticket.")
    doc.add_table(rows=1, cols=1).cell(0, 0).text = "Priority"
    doc.save(tmp_path / "guide.docx")
    book = Workbook()
    book.active.title = "Terms"
    book.active.append(["name", "meaning"])
    book.active.append(["slot", "seat"])
    book.save(tmp_path / "terms.xlsx")
    reg = ImportRegistry(tmp_path, "manuals")
    for name, raw, fragment in [
        ("guide.docx", None, "# Overview"),
        ("terms.xlsx", None, "## Terms"),
        ("note.txt", "背景说明".encode("gb18030"), "背景说明"),
        ("doc.adoc", b"= Rules\n\nRules apply.", "# Rules"),
        ("doc.rst", b"Title\n=====\n", "Title"),
        ("doc.markdown", b"# Manual", "# Manual"),
        ("doc.md", b"# Manual", "# Manual"),
        ("terms.csv", b"term,notes\nslot,seat", "| slot | seat |"),
        ("guide.htm", b"<h1>Gate</h1><nav>omit-me</nav><pre>return n;</pre>", "# Gate"),
        ("guide.html", b"<ul><li>Alpha</li></ul><script>omit-me</script>", "- Alpha"),
    ]:
        if raw is not None:
            (tmp_path / name).write_bytes(raw)
        row = reg.import_file(name, doc_kind="api_manual", scope_paths=["src/**"])
        assert row["conversion_status"] == "ok", row
        text = reg.path(row["normalized_relpath"]).read_text()
        assert fragment in text and "omit-me" not in text
        if name.endswith("docx"):
            assert "| Priority |" in text
        assert (
            reg.path("raw", row["import_id"], name).read_bytes() == (tmp_path / name).read_bytes()
        )
    manifest = build_source_manifest(tmp_path, imports_dir="manuals")
    accepted = [r for r in manifest.accepted if r.relative_path.startswith("manuals/")]
    assert len(accepted) == 10 and all(r.frontmatter["doc_kind"] == "api_manual" for r in accepted)
    registry_file = reg.path("registry.json")
    rows = json.loads(registry_file.read_text())
    rows[row["import_id"]]["enabled"] = False
    registry_file.write_text(json.dumps(rows))
    assert reg.path(row["normalized_relpath"]).relative_to(tmp_path).as_posix() not in {
        item.relative_path
        for item in build_source_manifest(tmp_path, imports_dir="manuals").accepted
    }


def _pdf(tmp_path):
    writer = PdfWriter()
    name = NameObject
    page = writer.add_blank_page(width=64, height=64)
    font = DictionaryObject(
        {
            name("/Type"): name("/Font"),
            name("/Subtype"): name("/Type1"),
            name("/BaseFont"): name("/Helvetica"),
        }
    )
    page[name("/Resources")] = DictionaryObject(
        {name("/Font"): DictionaryObject({name("/F1"): font})}
    )
    stream = DecodedStreamObject()
    stream.set_data(
        b"BT /F1 10 Tf (This is a real text page with more than forty nonblank characters.) Tj ET"
    )
    page[name("/Contents")] = writer._add_object(stream)
    for _ in range(2):
        page = writer.add_blank_page(width=64, height=64)
        pic = DecodedStreamObject()
        pic.set_data(b"\xff\x00\x00")
        pic.update(
            {
                name("/Subtype"): name("/Image"),
                name("/Width"): NumberObject(1),
                name("/Height"): NumberObject(1),
                name("/ColorSpace"): name("/DeviceRGB"),
                name("/BitsPerComponent"): NumberObject(8),
            }
        )
        page[name("/Resources")] = DictionaryObject(
            {name("/XObject"): DictionaryObject({name("/Im"): writer._add_object(pic)})}
        )
        stream = DecodedStreamObject()
        stream.set_data(b"q 64 0 0 64 0 0 cm /Im Do Q")
        page[name("/Contents")] = writer._add_object(stream)
    writer.write(tmp_path / "manual.pdf")


def test_scanned_pdf_and_real_multimodal_wire(tmp_path, monkeypatch, caplog):
    _pdf(tmp_path)
    reg = ImportRegistry(tmp_path)
    partial = reg.import_file("manual.pdf")
    assert (
        partial["skipped_scanned_pages"] == [2, 3] and "未配置多模态模型" in partial["warnings"][0]
    )
    assert partial["conversion_status"] == "partial_scanned_skipped"
    pytest.importorskip("pypdfium2")
    pytest.importorskip("PIL")
    client = LLMClient(
        api_key="test", base_url="http://example.invalid/v1", models=["vision"], max_retries=0
    )
    sent = []

    def post(url, **kwargs):
        parts = kwargs["json"]["messages"][0]["content"]
        image = parts[1]["image_url"]["url"].split(",", 1)[1]
        assert parts[0]["type"] == "text" and base64.b64decode(image).startswith(b"\x89PNG")
        sent.append(image)
        return SimpleNamespace(status_code=200, close=lambda: None)

    monkeypatch.setattr(client, "_session_for_thread", lambda: SimpleNamespace(post=post))
    monkeypatch.setattr(
        client,
        "_assemble_chat_response_with_usage",
        lambda _: (
            {"role": "assistant", "content": "Transcribed seats"},
            "stop",
            {"prompt_tokens": 25, "completion_tokens": 4},
        ),
    )
    trace = tmp_path / "trace"
    enable_conversation_recording(trace)
    try:
        row = reg.import_file("manual.pdf", vision_client=client, max_pages=1)
    finally:
        disable_conversation_recording()
        client.close()
    assert row["vision_transcribed_pages"] == [2] and row["skipped_scanned_pages"] == [3], row
    assert len(sent) == 1
    logs = "".join(p.read_text() for p in trace.rglob("*.jsonl"))
    assert "exchange" in logs and sent[0] not in logs + caplog.text
    assert "provenance: vision_ocr model: vision" in reg.path(row["normalized_relpath"]).read_text()
    with SourceIndex() as index:
        index.rebuild(tmp_path)
        [(section, _)] = index.search_sections("Transcribed seats")
        assert section["page_range"] == [2, 2] and section["source_name"] == "manual.pdf"

    def unavailable(*args):
        raise ImportError

    monkeypatch.setattr(converters, "_render_page", unavailable)
    row = reg.import_file("manual.pdf", vision_client=object())
    assert "vision_renderer_unavailable" in row["warnings"][0]


def test_limits_paths_and_sensitive_data(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "link").symlink_to(tmp_path, target_is_directory=True)
    reg = ImportRegistry(root, "manuals", max_file_bytes=300, max_total_bytes=400)
    for path in ("../foo", str(tmp_path / "foo"), "link/file", "C:\\elsewhere\\x"):
        with pytest.raises(ValueError):
            reg.import_file(path)
    with pytest.raises(ValueError):
        ImportRegistry(root, "link/imports").records()
    (root / "secret.txt").write_text("api_key: sample-secret")
    row = reg.import_file("secret.txt")
    assert row["conversion_status"] == "failed" and not reg.path(row["normalized_relpath"]).exists()
    (root / "hidden.html").write_text("<script>api_key: secret</script><p>Guide</p>")
    hidden = reg.import_file("hidden.html")
    assert hidden["conversion_status"] == "failed" and "敏感" in hidden["warnings"][0]
    (root / "large.txt").write_bytes(b"a" * 320)
    with pytest.raises(ValueError, match="max_file_bytes"):
        reg.import_file("large.txt")
    reg.path("normalized").symlink_to(tmp_path, target_is_directory=True)
    (root / "note.txt").write_text("normal")
    with pytest.raises(ValueError, match="symlink"):
        reg.import_file("note.txt")


def test_cli_import_and_removal(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path.parent)
    (tmp_path / "note.txt").write_text("An imported project note.")
    path = tmp_path / "zscope.yaml"
    data = yaml.safe_load(render_project_config(tmp_path, language="java"))
    data["llms"]["default"].update(
        base_urls=["http://localhost/v1"], models=["unit"], api_key="test"
    )
    path.write_text(yaml.safe_dump(data))
    cli = CliRunner()

    def run(*args):
        result = cli.invoke(main, ["-c", str(path), *args])
        assert result.exit_code == 0, result.exception
        return result.output.strip()

    row = json.loads(run("import", "note.txt", "--doc-kind", "architecture", "--scope", "src/**"))
    assert json.loads(run("imports")) == [row]
    assert json.loads(run("build"))["refs"] > 0
    assert run("remove-import", row["import_id"]) == row["import_id"]
    assert json.loads(run("imports")) == []
    missing = cli.invoke(main, ["-c", str(path), "remove-import", row["import_id"]])
    assert missing.exit_code == 1 and "未知 import_id" in missing.output


def test_multimodal_error_does_not_echo_image(tmp_path, caplog, monkeypatch):
    payload = "IMAGE_DATA_MARKER" * 1000
    parts = [{"type": "image_url", "image_url": {"url": "data:image/png;base64," + payload}}]
    messages = [{"role": "user", "content": parts}]
    client = LLMClient(
        api_key="test", base_url="http://example.invalid/v1", models=["vision"], max_retries=0
    )

    def fail(*args, **kwargs):
        raise RuntimeError(payload)

    monkeypatch.setattr(client, "_session_for_thread", lambda: SimpleNamespace(post=fail))
    enable_conversation_recording(tmp_path)
    try:
        assert (
            client._estimate_request_prompt_tokens(messages, tools=None, response_format=None) < 100
        )
        with pytest.raises(RuntimeError) as error:
            client.chat_completion(messages)
    finally:
        disable_conversation_recording()
        client.close()
    trace = "".join(f.read_text() for f in tmp_path.rglob("*.jsonl"))
    assert "IMAGE_DATA_MARKER" not in trace + caplog.text + str(error.value)


def test_chunked_tables_retain_headers_and_coordinates():
    header = ",".join(f"col{i}" for i in range(17))
    text = (
        header
        + "\n"
        + "\n".join(",".join(f"cell{row}-{i}" for i in range(17)) for row in range(200))
    )
    md = converters.convert("wide.csv", text.encode()).text
    assert md.count("<!-- rows:") == 4
    assert "<!-- rows: 102-201 cols: 17-17 -->" in md
    assert md.count("| col16 |") == 2 and "| cell199-16 |" in md


def test_config_rejects_unsafe_imports_dir_before_io(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "outside").symlink_to(tmp_path, target_is_directory=True)
    data = yaml.safe_load(render_project_config(root, language="java"))
    for relative in (str(tmp_path), "../escape", r"C:\escape", "outside/manuals"):
        data["project"]["wiki"]["imports_dir"] = relative
        with pytest.raises(ValueError):
            parse_user_config_v3_document(root / "zscope.yaml", data)
    assert not (tmp_path / "manuals").exists()
