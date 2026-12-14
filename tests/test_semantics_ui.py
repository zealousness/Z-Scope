"""Real shipped UI and HTTP with labelled synthetic discovery evidence."""

from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import threading

import pytest

from test_semantics_workflow import project, candidate, synthetic_receipt


@pytest.mark.skipif(not os.environ.get("ZSCOPE_UI_PLAYWRIGHT_MODULE"), reason="Requires Linux Playwright")
def test_confirmation_shows_automatic_condition_before_save(project, monkeypatch):
    from zscope.web import server
    from zscope.web.projects import ProjectLibrary

    library = ProjectLibrary(project.root.parent / "preview-projects.json")
    selected = library.open(str(project.config_path))["project"]["project_id"]
    row = candidate(project.root)
    row["cases"][0]["effect"] = "unknown"
    synthetic_receipt(project, monkeypatch, [row])
    monkeypatch.setattr(server, "_project_library", library)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.ZScopeHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        script = """
        const {chromium} = require(process.env.ZSCOPE_UI_PLAYWRIGHT_MODULE);
        (async () => {
          const browser = await chromium.launch({executablePath:process.env.ZSCOPE_UI_CHROMIUM});
          try {
            const page = await browser.newPage();
            page.setDefaultTimeout(12000);
            await page.goto(process.argv[1], {waitUntil:'networkidle'});
            await page.locator('.sem-row button').first().click();
            await page.getByRole('button',{name:'预检确认',exact:true}).click();
            const panel = page.getByRole('region',{name:'确认审阅提交'});
            await panel.getByText(/确认后将从效果未知改为每次调用都生效/).waitFor();
            await panel.getByText(/当前条件.*每次调用 → 效果未知/).waitFor();
            await panel.getByText(/提交后.*每次调用 → 产生上述效果/).waitFor();
            await panel.getByRole('button',{name:'返回调整'}).click();
          } finally { await browser.close(); }
        })().catch(e => {console.error(e);process.exitCode=1;});
        """
        url = f"http://127.0.0.1:{httpd.server_port}/?project={selected}#tab=semantics"
        subprocess.run(["node", "-e", script, url], check=True, timeout=60)
        assert project.read()[1]["interfaces"][0]["status"] == "pending"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
        library.close()


@pytest.mark.skipif(
    not os.environ.get("ZSCOPE_UI_PLAYWRIGHT_MODULE"), reason="Requires Linux Playwright"
)
def test_semantics_ui_review_drafts_navigation_and_layout(project, monkeypatch):
    from zscope.web import server
    from zscope.web.projects import ProjectLibrary

    library = ProjectLibrary(project.root.parent / "browser-projects.json")
    selected = library.open(str(project.config_path))["project"]["project_id"]
    fresh = project.root.parent / "fresh"
    fresh.mkdir()
    fresh_id = library.create(
        {
            "directory": str(fresh),
            "language": "c_cpp",
            "base_url": "http://127.0.0.1:1",
            "model": "synthetic",
            "api_key": "synthetic",
        }
    )["project"]["project_id"]
    rows = []
    for index in range(95):
        row = candidate(project.root, f"project:allocate_{index:03d}", valid=index != 2)
        row["selector"]["name"] = f"buffer_allocate_{index:03d}"
        row["selector"]["usr"] += str(index)
        row["variants"][0]["usr"] = row["selector"]["usr"]
        rows.append(row)
    synthetic_receipt(project, monkeypatch, rows)
    monkeypatch.setattr(server, "_project_library", library)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.ZScopeHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    root = Path(__file__).resolve().parents[1]
    output = root / "docs/design/webui/assets/primitives"
    output.mkdir(parents=True, exist_ok=True)
    try:
        result = subprocess.run(
            ["node", "tests/fixtures/semantics_ui.cjs"],
            cwd=root,
            env={
                **os.environ,
                "ZSCOPE_SEM_BASE": f"http://127.0.0.1:{httpd.server_port}",
                "ZSCOPE_SEM_PROJECT": selected,
                "ZSCOPE_SEM_FRESH": fresh_id,
                "ZSCOPE_SEM_OUTPUT": str(output),
            },
            capture_output=True,
            text=True,
            timeout=180,
        )
        (output / "browser.log").write_text(result.stdout + result.stderr)
        assert result.returncode == 0, result.stdout + result.stderr
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
        library.close()
