"""Human choices on advisory pairs, independent of discovery and execution."""

import json
import os
import subprocess
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from click.testing import CliRunner

from test_semantics_workflow import base, project, synthetic_receipt
from zscope.cli.config_cli import main
from zscope.cli.serve import AssistantServer
from zscope.mcp.assistant import AssistantProvider
from zscope.web.projects import ProjectLibrary


def group(build="build-one", protocol="pool", name="pool"):
    apis = [
        {
            "name": n,
            "file": "unit.c",
            "line": 1,
            "usr": "usr-" + n,
            "build_context_id": build,
            "definition_id": "def-" + n,
            "origin": "recommended",
            "operation": operation,
            "variants": [{"build_context_id": build, "usr": "usr-" + n}],
        }
        for n, operation in [(name + "_take", "get"), (name + "_put", "put")]
    ]
    return {
        "id": name + "-" + build,
        "protocol": protocol,
        "build_context_id": build,
        "status": "recommended",
        "resource_family": "record:" + name,
        "interfaces": apis,
        "missing_evidence": [],
        "other_pairs": [],
        "primary_pairs": [
            {
                "id": "p1",
                "kind": protocol,
                "acquire_id": apis[0]["definition_id"],
                "release_id": apis[1]["definition_id"],
                "acquire": apis[0]["name"],
                "release": apis[1]["name"],
                "reason": "模型依据",
                "condition": "原始说明",
                "caller_count": 1,
                "paired_callers": 1,
                "file_count": 1,
                "module_count": 1,
            }
        ],
    }


@pytest.fixture
def catalog(project, monkeypatch):
    synthetic_receipt(project, monkeypatch, recommended_groups=[group(), group("build-two")])
    return project


def cards(service, params=""):
    status, page = service.get("/api/semantics/entries", "state=recommended" + params)
    assert status == 200, page
    return page


def item(row, **updates):
    return {
        "key": row["key"],
        "row_version": row["row_version"],
        "decision": "registered",
        **updates,
    }


def test_registration_is_scoped_editable_and_not_executable(catalog, monkeypatch):
    path = catalog.location()
    before = path.read_bytes()
    versions = base(catalog)
    original = cards(catalog)
    a, b = original["pair_reviews"]
    assert a["key"] != b["key"]
    endpoint = "/api/semantics/recommendations"
    payload = {
        **versions,
        "items": [item(a, condition="人工说明", note="核对过"), item(b, decision="ignored")],
    }
    assert catalog.post(endpoint, {**payload, "preview": True})[1]["saved"] is False
    assert cards(catalog) == original
    assert catalog.post(endpoint, {**payload, "items": [item(a), item(a)]})[0] == 400
    assert catalog.post(endpoint, {**payload, "items": [item(a, effects=[])]})[0] == 400
    assert (
        catalog.post(endpoint, {**payload, "items": [item(a), item(b, row_version="old")]})[0]
        == 409
    )
    assert cards(catalog) == original
    code, result = catalog.post(endpoint, payload)
    assert code == 200 and result["saved"] and result["scope"] == "catalog_only"
    assert catalog.post(endpoint, payload)[0] == 409
    (registered,) = cards(catalog, "&decision=registered")["pair_reviews"]
    assert registered["builds"] == ["build-one"] and registered["note"] == "核对过"
    assert cards(catalog, "&decision=ignored")["pair_reviews"][0]["builds"] == ["build-two"]
    assert cards(catalog)["rows"] == original["rows"]
    assert path.read_bytes() == before and base(catalog) == versions
    assert catalog.get("/api/semantics/entries", "state=todo")[1]["total"] == 0
    assert (
        catalog.post(endpoint, {**versions, "items": [item(registered, decision="unreviewed")]})[0]
        == 200
    )
    assert cards(catalog)["pair_reviews"][0]["decision"] == "unreviewed"
    assert catalog.post(endpoint, payload)[0] == 409  # undo must not resurrect a stale write
    assert path.read_bytes() == before
    changed = group("build-two")
    changed["id"] = "regrouped"
    changed["primary_pairs"][0].update(reason="解释变化", id="p7", caller_count=85)
    synthetic_receipt(catalog, monkeypatch, recommended_groups=[changed, group("build-three")])
    assert [r["decision"] for r in cards(catalog)["pair_reviews"]] == ["ignored", "unreviewed"]
    assert catalog.post(endpoint, payload)[0] == 409


def test_cli_and_mcp_show_the_same_directory_decisions(catalog, assistant):
    _, key, provider = assistant
    left, right = cards(catalog)["pair_reviews"]
    code, _ = catalog.post(
        "/api/semantics/recommendations",
        {
            **base(catalog),
            "items": [item(left), item(right, decision="ignored")],
        },
    )
    assert code == 200
    result = provider.call_tool("semantics.entries", {"project_id": key, "state": "recommended"})
    args = ["review-semantics", "--config", str(catalog.config_path), "--catalog", "recommended"]
    cli = CliRunner().invoke(main, [*args, "--json"])
    assert cli.exit_code == 0, cli.output
    doc = json.loads(cli.output)
    assert doc["catalog"] == result["rows"]
    assert doc["pair_reviews"] == result["pair_reviews"]
    assert doc["review_counts"] == {"registered": 1, "ignored": 1, "unreviewed": 0}
    text = CliRunner().invoke(main, args)
    assert "已登记 · 仅目录" in text.output and "已忽略" in text.output


@pytest.fixture
def assistant(catalog):
    provider = AssistantProvider(ProjectLibrary(catalog.root.parent / "projects.json"))
    project_id = provider.library.open(str(catalog.config_path))["project"]["project_id"]
    with AssistantServer(("127.0.0.1", 0), provider) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield "http://127.0.0.1:" + str(server.server_port), project_id, provider
        finally:
            server.shutdown()
            thread.join()


def propose(catalog, project_id):
    page = cards(catalog)
    return {
        "project_id": project_id,
        "version": page["version"],
        "evidence_version": page["evidence_version"],
        "items": [item(row) for row in page["pair_reviews"]],
    }


def test_mcp_never_accepts_agent_supplied_choices(assistant, catalog):
    url, key, provider = assistant
    args = propose(catalog, key)
    request = provider.call_tool("semantics.review_recommendations", args)["confirmation"]
    confirm = {"project_id": key, "review_id": request["review_id"]}
    assert request["mode"] == "web" and request["web_path"].startswith("/?project=")
    assert provider.call_tool("semantics.confirm_review", confirm)["state"] == "pending"
    for forbidden in ({"selected": ["item_1"]}, {"approved": True}, {"items": args["items"]}):
        with pytest.raises(ValueError, match="unexpected"):
            provider.call_tool("semantics.confirm_review", {**confirm, **forbidden})
    assert cards(catalog)["review_counts"]["registered"] == 0
    args["items"][0]["note"] = "迟到的改写"
    endpoint = url + "/api/semantics/confirmation"
    headers = {"X-ZScope-Project": key, "Content-Type": "application/json"}

    def choose(selection):
        data = json.dumps({"review_id": request["review_id"], "selected": selection}).encode()
        return json.load(urlopen(Request(endpoint, data=data, headers=headers), timeout=10))

    for bad in (["*"], ["item_1", "item_1"], [True], True):
        with pytest.raises(HTTPError) as exc:
            choose(bad)
        assert exc.value.code == 409
    receipt = choose(["item_1"])
    assert receipt["count"] == 1 and receipt["saved"]
    assert choose(["item_2"]) == receipt
    assert provider.call_tool("semantics.confirm_review", confirm)["selected"] == ["item_1"]
    a, b = cards(catalog)["pair_reviews"]
    assert a["note"] == "" and a["source"] == "mcp"
    assert a["decision"] == "registered" and b["decision"] == "unreviewed"
    # A later preview must omit already registered pairs without shifting user choices.
    fresh = propose(catalog, key)
    remainder = provider.call_tool("semantics.review_recommendations", fresh)
    assert remainder["unchanged"] == [a["key"]]
    assert len(remainder["confirmation"]["options"]) == 1
    assert "build-two" in remainder["confirmation"]["options"][0]["title"]
    request = remainder["confirmation"]
    assert choose(["item_1"])["changes"][0]["key"] == b["key"]
    nothing = provider.call_tool("semantics.review_recommendations", propose(catalog, key))
    assert nothing["state"] == "unchanged" and "confirmation" not in nothing


def test_stale_preview_never_overwrites_another_editor(assistant, catalog):
    _, key, provider = assistant
    first = propose(catalog, key)
    request = provider.call_tool("semantics.review_recommendations", first)["confirmation"]
    code, _ = catalog.post(
        "/api/semantics/recommendations",
        {
            **base(catalog),
            "items": [{**first["items"][1], "decision": "ignored"}],
        },
    )
    assert code == 200
    receipt = provider.review_inbox.decide(catalog, request["review_id"], ["item_1", "item_2"])
    assert not receipt["saved"] and receipt["code"] == "semantics_conflict"
    assert [r["decision"] for r in cards(catalog)["pair_reviews"]] == ["unreviewed", "ignored"]
    assert provider.review_inbox.decide(catalog, request["review_id"], ["item_1"]) == receipt


def test_source_change_after_preflight_requires_fresh_review(assistant, catalog):
    _, key, provider = assistant
    request = provider.call_tool("semantics.review_recommendations", propose(catalog, key))[
        "confirmation"
    ]
    source = catalog.root / "unit.c"
    source.write_text(source.read_text() + "\n// changed after opening confirmation\n")
    receipt = provider.review_inbox.decide(catalog, request["review_id"], ["item_1"])
    assert receipt["state"] == "failed" and not receipt["saved"]
    assert not list((catalog.root / ".zscope_snapshots/semantics").glob("catalog-reviews-*.json"))


def test_other_pairs_have_separate_decisions_and_group_scope(project, monkeypatch):
    primary = group()
    other = group(name="alias")
    primary["interfaces"].extend(other["interfaces"])
    pair = other["primary_pairs"][0]
    pair.update(id="p2", counterexamples=[{"caller": "other"}])
    primary["other_pairs"].append(pair)
    synthetic_receipt(project, monkeypatch, recommended_groups=[primary])
    a, b = cards(project)["pair_reviews"]
    assert b["has_counterexamples"] and not a["has_counterexamples"]
    assert (
        project.post("/api/semantics/recommendations", {**base(project), "items": [item(b)]})[0]
        == 200
    )
    matches = cards(project, "&decision=registered")
    assert [r["key"] for r in matches["pair_reviews"]] == [b["key"]]
    assert not matches["rows"][0]["primary_pairs"]
    assert matches["rows"][0]["other_pairs"] == [pair]
    assert cards(project)["pair_reviews"][0]["decision"] == "unreviewed"


def test_confirmation_is_project_bound_and_expires(assistant, catalog, monkeypatch):
    _, key, provider = assistant
    import zscope.mcp.assistant_reviews as reviews
    import time
    from types import SimpleNamespace

    request = provider.call_tool("semantics.review_recommendations", propose(catalog, key))[
        "confirmation"
    ]
    token = request["review_id"]
    with pytest.raises(ValueError, match="不属于当前工程"):
        provider.review_inbox.status(catalog.root / "other.yaml", token)
    late = time.monotonic() + 3600
    monkeypatch.setattr(reviews, "time", SimpleNamespace(monotonic=lambda: late))
    with pytest.raises(ValueError, match="失效"):
        provider.review_inbox.decide(catalog, token, ["item_1"])
    assert cards(catalog)["review_counts"]["registered"] == 0


def post_mcp(url, payload, session=""):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if session:
        headers["Mcp-Session-Id"] = session
    request = Request(url + "/mcp", data=json.dumps(payload).encode(), headers=headers)
    return urlopen(request, timeout=12)


def message(response):
    assert response.readline().strip() == b"event: message"
    data = response.readline().removeprefix(b"data: ")
    assert not response.readline().strip()
    return json.loads(data)


def tool_request(name, args):
    return {
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {"name": "zscope.semantics." + name, "arguments": args},
    }


@pytest.mark.parametrize(
    "answer,expected",
    [
        ({"action": "accept", "content": {"item_1": False, "item_2": True}}, 1),
        ({"action": "accept", "content": {"item_1": "true"}}, 0),
        ({"action": "decline", "content": {"item_1": True}}, 0),
        ({"action": "cancel"}, 0),
        ({"action": "accept", "content": {"all": True}}, 0),
    ],
)
def test_user_picks_in_mcp_form_once(assistant, catalog, answer, expected):
    url, key, _ = assistant
    init = {
        "jsonrpc": "2.0",
        "method": "initialize",
        "id": 1,
        "params": {"protocolVersion": "2025-06-18", "capabilities": {"elicitation": {}}},
    }
    with post_mcp(url, init) as response:
        session = response.headers["Mcp-Session-Id"]
        assert session
    args = propose(catalog, key)
    with post_mcp(url, tool_request("review_recommendations", args), session) as response:
        proposal = message(response)["result"]["structuredContent"]["confirmation"]
        assert proposal["mode"] == "form" and "web_path" not in proposal
    confirm = tool_request(
        "confirm_review", {"project_id": key, "review_id": proposal["review_id"]}
    )
    with post_mcp(url, confirm) as foreign:
        assert message(foreign)["result"]["isError"]
    with post_mcp(url, confirm, session) as response:
        question = message(response)
        assert question["method"] == "elicitation/create"
        assert "不改变扫描契约" in question["params"]["message"]
        choices = question["params"]["requestedSchema"]["properties"]
        assert list(choices) == ["item_1", "item_2"]
        assert all(c["default"] is False for c in choices.values())
        assert "build-two" in choices["item_2"]["title"]
        with post_mcp(
            url, {"jsonrpc": "2.0", "id": question["id"], "result": answer}, session
        ) as accepted:
            assert accepted.status == 202
        receipt = message(response)["result"]["structuredContent"]
        assert receipt["state"] == ("saved" if expected else "cancelled")
    with post_mcp(url, confirm, session) as replay:
        assert message(replay)["result"]["structuredContent"] == receipt
    reviews = cards(catalog)
    assert reviews["review_counts"]["registered"] == expected
    assert reviews["pair_reviews"][0]["decision"] == "unreviewed"


def test_cancel_pending_client_form_and_ignore_late_reply(assistant, catalog):
    url, key, _ = assistant
    init = {
        "jsonrpc": "2.0",
        "method": "initialize",
        "id": 1,
        "params": {"protocolVersion": "2025-06-18", "capabilities": {"elicitation": {"form": {}}}},
    }
    with post_mcp(url, init) as response:
        session = response.headers["Mcp-Session-Id"]
    with post_mcp(url, init) as response:
        other = response.headers["Mcp-Session-Id"]
    with post_mcp(
        url, tool_request("review_recommendations", propose(catalog, key)), session
    ) as response:
        proposal = message(response)["result"]["structuredContent"]["confirmation"]
    confirm = tool_request(
        "confirm_review", {"project_id": key, "review_id": proposal["review_id"]}
    )
    with post_mcp(url, confirm, session) as response:
        question = message(response)
        reply = {
            "jsonrpc": "2.0",
            "id": question["id"],
            "result": {"action": "accept", "content": {"item_1": True}},
        }
        with pytest.raises(HTTPError) as mismatched:
            post_mcp(url, reply, other)
        assert mismatched.value.code == 400
        cancel = {
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": confirm["id"]},
        }
        with post_mcp(url, cancel, session) as accepted:
            assert accepted.status == 202
        assert message(response)["result"]["structuredContent"]["state"] == "cancelled"
    with pytest.raises(HTTPError) as late:
        post_mcp(url, reply, session)
    assert late.value.code == 400
    assert cards(catalog)["review_counts"]["registered"] == 0


@pytest.mark.skipif(
    not os.environ.get("ZSCOPE_UI_PLAYWRIGHT_MODULE"), reason="Linux Playwright required"
)
def test_assistant_web_confirmation_and_catalog_controls(assistant, catalog):
    url, key, provider = assistant
    before = catalog.location().read_bytes()
    request = provider.call_tool("semantics.review_recommendations", propose(catalog, key))[
        "confirmation"
    ]
    subprocess.run(
        ["node", "tests/fixtures/catalog_reviews.cjs", url + request["web_path"]],
        timeout=70,
        check=True,
    )
    status = provider.call_tool(
        "semantics.confirm_review", {"project_id": key, "review_id": request["review_id"]}
    )
    assert status["saved"] and status["selected"] == ["item_2"]
    assert catalog.location().read_bytes() == before
    first, second = cards(catalog)["pair_reviews"]
    assert first["decision"] == "unreviewed"
    assert second["source"] == "web" and second["note"] == "人工补充条件"
