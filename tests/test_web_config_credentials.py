"""Credential replacement through the shipped configuration form."""

import json
from pathlib import Path
import shutil
import subprocess

import pytest

from zscope.config.support import _parse_llms


@pytest.mark.parametrize("replacement", ["fixture-new-key", "${FIXTURE_NEW_KEY}", "", "  "])
def test_config_form_replaces_multiple_credentials_or_preserves_blank(replacement):
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required to execute the shipped configuration form")
    root = Path(__file__).resolve().parents[1]
    document = {
        "config_version": 3,
        "project": {"language": "java", "targets": [{"id": "main"}]},
        "llms": {
            "default": {
                "base_urls": ["https://first.invalid/v1", "https://second.invalid/v1"],
                "models": ["fixture-model"],
                "api_keys": ["${FIXTURE_FIRST_KEY}", "${FIXTURE_SECOND_KEY}"],
            },
            "wiki_compiler": {
                "base_urls": ["https://wiki.invalid/v1"],
                "models": ["fixture-wiki"],
                "api_key": "${FIXTURE_WIKI_KEY}",
            },
        },
    }
    script = """
const fs = require('node:fs');
global.window = {};
require('./zscope/web/static/dashboard_config.js');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const editor = {...window.ZScopeConfigEditor, workbenchId: () => 'fixture'};
editor.structuredConfig = input.document;
editor.populateV3Form(input.document);
editor.v3Form.profiles.find(profile => profile.name === 'default').api_key = input.replacement;
console.log(JSON.stringify({result: editor.buildV3Config(), original: editor.structuredConfig}));
"""
    result = subprocess.run(
        [node, "-e", script],
        cwd=root,
        input=json.dumps({"document": document, "replacement": replacement}),
        text=True,
        capture_output=True,
        check=True,
        timeout=10,
    )
    payload = json.loads(result.stdout)
    profiles = payload["result"]["llms"]
    assert payload["original"] == document
    assert profiles["wiki_compiler"] == document["llms"]["wiki_compiler"]
    if replacement.strip():
        assert "api_keys" not in profiles["default"]
        assert profiles["default"]["api_key"] == replacement
        assert len(_parse_llms(profiles)["default"].endpoint_slots) == 2
    else:
        assert profiles == document["llms"]
        assert len(_parse_llms(profiles)["default"].endpoint_slots) == 2
