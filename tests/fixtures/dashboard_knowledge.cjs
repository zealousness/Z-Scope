const assert = require('node:assert/strict');
const {chromium} = require(process.env.ZSCOPE_UI_PLAYWRIGHT_MODULE);

async function checkPublishedWikiConflicts(page, url) {
  // The published revision still has conflicts after the live document list changes.
  const active = {revision_id:'wikirev_limits', updated_at:'2026-01-02T00:00:00Z'};
  const wiki = {
    badges:{attention:0, conflicts:2},
    dashboard:{mode:'active', status:{available:true, active}, task:{status:'idle'},
      sources_current:false, imports:[], documents:[], document_count:0,
      project_brief:null, human_overrides:[], constraints:[]},
    conflicts:{...active, count:2, groups:[{
      subject:{kind:'api', canonical_id:'api:parse_byte'}, kind:'input_range', items:[
        {constraint_id:'limit_a', statement:'输入上限为 127。', source_refs:['a']},
        {constraint_id:'limit_b', statement:'输入上限为 255。', source_refs:['b']},
      ],
    }], sources:{
      a:{relative_path:'docs/limits.md', heading_path:['Limits'], start_line:12, end_line:14,
        excerpt:'The largest accepted value is 127.'},
      b:{relative_path:'docs/api.md', heading_path:['API'], start_line:5, end_line:6,
        excerpt:'Values up to 255 are accepted.'},
    }},
  };
  for (const [name, json] of Object.entries(wiki)) {
    await page.route(url.origin + '/api/wiki/' + name, route => route.fulfill({json}));
  }
  await page.goto(url.href);
  const nav = page.getByRole('navigation',{name:'主导航'});
  await nav.getByRole('button',{name:/项目知识库/}).filter({hasText:'2 条冲突'}).click();
  const panel = page.locator('.wiki-conflicts');
  await panel.getByText('2 条约束 · 1 组').waitFor();
  await panel.getByText(/文档清单已变化/).waitFor();
  const group = panel.locator('details.wiki-conflict-group[open]');
  const items = group.locator('.wiki-conflict-item');
  await items.filter({hasText:'输入上限为 127。'}).waitFor();
  await items.filter({hasText:'输入上限为 255。'}).waitFor();
  assert.equal(await items.count(),2);
  const source = items.filter({hasText:'输入上限为 127。'}).locator('details.wiki-conflict-source');
  await source.locator('summary').filter({hasText:'docs/limits.md · Limits · 第 12–14 行'}).click();
  await source.locator('pre').filter({hasText:'The largest accepted value is 127.'}).waitFor();
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.ZSCOPE_UI_CHROMIUM, headless:true});
  try {
    const errors = [], foreign = [];
    const url = new URL(process.argv[2]);
    async function newPage() {
      const page = await browser.newPage({locale:'zh-CN', viewport:{width:1360,height:900}});
      page.setDefaultTimeout(12000);
      page.on('pageerror', error => errors.push(error.message));
      await page.route('**/*', route => {
        if (new URL(route.request().url()).origin !== url.origin) { foreign.push(route.request().url()); return route.abort(); }
        return route.continue();
      });
      return page;
    }
    const page = await newPage();
    const memoryReads = [];
    page.on('request', request => {
      const path = new URL(request.url()).pathname;
      if (path.startsWith('/api/review_memory/')) memoryReads.push(path);
    });
    const [badges] = await Promise.all([
      page.waitForResponse(res => new URL(res.url()).pathname === '/api/review_memory/badges'),
      page.goto(url.href),
    ]);
    assert.equal(badges.status(),200);
    assert.deepEqual(memoryReads,['/api/review_memory/badges']);
    const nav = page.getByRole('navigation',{name:'主导航'});
    await nav.getByRole('button',{name:'项目知识库'}).click();
    await page.locator('[x-ref="wikiUpload"]').setInputFiles({name:'handbook.txt',mimeType:'text/plain',
      buffer:Buffer.from('Quartz service controls the deployment window.')});
    await page.getByRole('row').filter({hasText:'handbook.txt'}).getByRole('button',{name:'预览'}).click();
    await page.getByRole('dialog',{name:'归一化 Markdown 预览'}).getByText(/Quartz service/).waitFor();
    await page.getByRole('button',{name:'关闭预览'}).click();
    await page.getByRole('button',{name:'增量重编',exact:true}).click();
    await page.locator('.knowledge-status').getByText('编译完成').waitFor();
    await page.getByRole('textbox',{name:'检索词'}).fill('Quartz');
    await page.getByRole('button',{name:'检索',exact:true}).click();
    await page.locator('.wiki-hit').filter({hasText:'Quartz'}).first().waitFor();
    let releaseCounts;
    const delayed = new Promise(resolve=>{releaseCounts=resolve;});
    await page.route('**/api/review_memory/report_counts', async route=>{
      await delayed;
      await route.continue();
    }, {times:1});
    await nav.getByRole('button',{name:/误报记忆/}).click();
    await page.getByRole('heading',{name:'同点基线台账'}).waitFor();
    const pattern = page.locator('article.memory-record').filter({hasText:'shared_buffer is limited by the caller'});
    await pattern.getByText('已失效',{exact:true}).waitFor();
    assert.ok((await page.locator('.memory-metrics').innerText()).includes('—'));
    releaseCounts();
    await pattern.getByRole('button',{name:'启用',exact:true}).click();
    await pattern.getByText('已启用',{exact:true}).waitFor();
    await page.getByRole('button',{name:'转为 Wiki 约束文档',exact:true}).click();
    await page.getByRole('button',{name:'已写入托管文档',exact:true}).waitFor();
    await page.getByRole('button',{name:'查看来源文档',exact:true}).click();
    await page.getByRole('dialog',{name:'归一化 Markdown 预览'}).getByText(/promoted_from_review_memory:/).waitFor();
    await page.getByRole('button',{name:'关闭预览'}).click();
    await nav.getByRole('button',{name:/误报记忆/}).click();
    await page.getByRole('button',{name:'创建待审原语',exact:true}).click();
    await page.getByRole('button',{name:'已提交原语审阅',exact:true}).waitFor();
    await page.getByRole('button',{name:'查看原语条目',exact:true}).click();
    await page.getByRole('heading',{name:'f',exact:true}).waitFor();
    await page.locator('.sem-detail .ui-tag.is-pending').first().waitFor();
    await nav.getByRole('button',{name:'问题工作台'}).click();
    await page.getByRole('button',{name:'已抑制误报 (1)'}).click();
    await page.getByRole('button',{name:'查看证据',exact:true}).click();
    await page.locator('article.markdown-report').filter({hasText:'copy_checked'}).waitFor();
    await page.getByRole('button',{name:'复核与处置',exact:true}).click();
    await page.getByText('如需复核，请先在上方恢复该问题。').waitFor();
    assert.equal(await page.getByRole('button',{name:'保存复核',exact:true}).count(),0);
    await page.getByRole('button',{name:'一键恢复 / 推翻'}).click();
    await page.getByRole('button',{name:'已抑制误报 (0)'}).waitFor();
    await page.getByRole('button',{name:'含需复核',exact:true}).click();
    await page.getByText(/代码漂移后重新打开 · 原检查条件/).waitFor();
    await page.getByText('引用的 Wiki 章节',{exact:true}).click();
    await page.getByText('clock.pdf · Timing · 第 3 页',{exact:true}).waitFor();
    await page.getByRole('button',{name:'复核与处置',exact:true}).click();
    await page.getByLabel('验证状态',{exact:true}).selectOption('rejected');
    await page.getByRole('textbox',{name:'人工反驳 / 复核说明'}).fill('误报');
    await page.getByText(/仍可保存，仅抑制本条/).waitFor();
    await page.getByRole('button',{name:'AI 整理理由'}).waitFor();
    await nav.getByRole('button',{name:'项目设置'}).click();
    await page.getByLabel('视觉模型',{exact:true}).waitFor();
    await page.getByText('模型配置：default',{exact:true}).click();
    await page.getByText('高级模型参数',{exact:true}).click();
    const profile = page.locator('label').filter({has:page.locator('[title="supports_vision"]')}).locator('select');
    await profile.selectOption('true');
    await page.getByLabel('视觉模型',{exact:true}).selectOption('default');
    await page.getByLabel('每份文档最多转写页数').fill('7');
    await page.getByLabel(/^误报记忆模式/).selectOption('off');
    const save = page.getByRole('button',{name:'保存项目配置',exact:true});
    const [wikiBadges, memoryOverview] = await Promise.all([
      page.waitForResponse(res => new URL(res.url()).pathname === '/api/wiki/badges'),
      page.waitForResponse(res => new URL(res.url()).pathname === '/api/review_memory/summary'),
      save.click(),
    ]);
    assert.equal(wikiBadges.status(),200);
    assert.equal(memoryOverview.status(),200);
    assert.equal((await memoryOverview.json()).mode,'off');
    await page.waitForFunction(() => window.Alpine.$data(document.querySelector('[x-data]')).configDirty === false);
    const cfg = await page.evaluate(async () => (await (await fetch('/api/config/structured')).json()).config);
    assert.equal(cfg.project.wiki.vision_llm_ref,'default');
    assert.equal(cfg.project.wiki.vision_max_pages_per_doc,7);
    assert.equal(cfg.llms.default.supports_vision,true);
    await checkPublishedWikiConflicts(await newPage(), url);
    assert.deepEqual(foreign, []);
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
